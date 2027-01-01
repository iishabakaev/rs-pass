use std::io::Read as _;

use reqwest::StatusCode;
use reqwest::blocking::{RequestBuilder, Response};
use rs_pass_model::VaultId;
use rs_pass_sync_proto::membership::MemberKey;
use rs_pass_sync_proto::server::CONTENT_TYPE;
use rs_pass_sync_proto::server::account_discovery::{
    Capability, LookupRequest, LookupResponse, ROUTE, VERSION, valid_email,
};

use super::{Login, ServerTransport, http};
use crate::{Error, Result};

const PROBE: &str = "read account discovery capability";
const LOOKUP: &str = "look up account";
const MAX_RESPONSE_BYTES: u64 = 4096;

/// A directory match is a candidate for out-of-band verification.
#[derive(Debug)]
pub enum AccountLookup {
    Unsupported,
    NotFound,
    Found(Box<MemberKey>),
}

impl ServerTransport {
    /// Check the configured vault endpoint without credentials or email.
    ///
    /// # Errors
    /// Invalid server URL, network or malformed capability response.
    pub fn supports_account_discovery(server: &str, vault: VaultId) -> Result<bool> {
        crate::server_log::run("directory_capability", || {
            Self::open(server, vault)?.directory_capability()
        })
    }

    /// Check capability, sign in as this device and look up one exact email. All requests
    /// stay on the configured server, and unsupported servers receive no email.
    ///
    /// # Errors
    /// Invalid email or server URL, login, network or malformed response.
    pub fn lookup_account(
        server: &str,
        vault: VaultId,
        login: &Login<'_>,
        email: &str,
    ) -> Result<AccountLookup> {
        crate::server_log::run("directory_lookup", || {
            Self::lookup_directory_account(server, vault, login, email)
        })
    }

    fn lookup_directory_account(
        server: &str,
        vault: VaultId,
        login: &Login<'_>,
        email: &str,
    ) -> Result<AccountLookup> {
        if !valid_email(email) {
            return Err(format_error("invalid email"));
        }
        let connection = Self::open(server, vault)?;
        if !connection.directory_capability()? {
            return Ok(AccountLookup::Unsupported);
        }
        let connection = connection.log_in(login)?;
        let token = connection.token.as_ref().ok_or(Error::Unauthorized)?;
        let req = connection
            .http
            .post(connection.url(ROUTE)?)
            .bearer_auth(token.as_str());
        let response = send(LOOKUP, http::cbor(req, &LookupRequest { email })?)?;
        match response.status() {
            StatusCode::OK => {
                let response: LookupResponse = read(LOOKUP, response)?;
                Ok(AccountLookup::Found(Box::new(MemberKey::parse(
                    &response.member_key,
                )?)))
            }
            StatusCode::NOT_FOUND => Ok(AccountLookup::NotFound),
            StatusCode::UNAUTHORIZED => Err(Error::Unauthorized),
            _ => Err(refused(LOOKUP, &response)),
        }
    }

    fn directory_capability(&self) -> Result<bool> {
        let response = send(PROBE, self.http.get(self.url(ROUTE)?))?;
        match response.status() {
            StatusCode::OK => {
                let capability: Capability = read(PROBE, response)?;
                Ok(capability.version == VERSION)
            }
            StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED => Ok(false),
            _ => Err(refused(PROBE, &response)),
        }
    }
}

fn send(op: &'static str, req: RequestBuilder) -> Result<Response> {
    req.send().map_err(|error| Error::Http {
        op,
        reason: error.without_url().to_string(),
    })
}

fn read<T: for<'b> minicbor::Decode<'b, ()>>(op: &'static str, response: Response) -> Result<T> {
    let content_type = response.headers().get(reqwest::header::CONTENT_TYPE);
    if content_type.is_none_or(|value| value.as_bytes() != CONTENT_TYPE.as_bytes()) {
        return Err(format_error("unexpected content type"));
    }
    let mut body = Vec::new();
    let read = response
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|_| Error::Http {
            op,
            reason: "failed to read reply".into(),
        })?;
    if read as u64 > MAX_RESPONSE_BYTES {
        return Err(format_error("response exceeds the size limit"));
    }
    let mut decoder = minicbor::Decoder::new(&body);
    let value = decoder.decode().map_err(|_| format_error("invalid CBOR"))?;
    if decoder.position() != body.len() {
        return Err(format_error("invalid CBOR"));
    }
    Ok(value)
}

fn refused(op: &'static str, response: &Response) -> Error {
    Error::Server {
        op,
        status: response.status().as_u16(),
        code: None,
    }
}

fn format_error(reason: &'static str) -> Error {
    rs_pass_sync_proto::Error::Format {
        what: "account discovery",
        reason: reason.into(),
    }
    .into()
}
