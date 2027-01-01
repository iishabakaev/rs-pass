use std::io::Read as _;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_crypto::{Purpose, SigningKey};
use rs_pass_model::{ShareId, VaultId};
use rs_pass_sync_proto::server::{
    self as wire,
    sharing::{
        Issue, MAX_CIPHERTEXT, MAX_ENVELOPE, MAX_ESCROW_CIPHERTEXT, Operation, Parcel, Proof,
        Shares, Summary,
    },
};
use secrecy::{ExposeSecret, SecretString};
use url::Url;
use zeroize::Zeroizing;

use super::{ServerTransport, http};
use crate::{Error, Result};

const LINK_VERSION: &str = "rs-share1";

/// A share address. The link secret is never part of the request URL or shown by Debug.
pub struct ShareLink {
    server: Url,
    vault: VaultId,
    id: ShareId,
    kind: LinkKind,
}

enum LinkKind {
    Item {
        seed: Zeroizing<[u8; 32]>,
        passphrase: bool,
    },
    Emergency([u8; 32]),
    Escrow([u8; 32]),
}

impl core::fmt::Debug for ShareLink {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ShareLink").finish_non_exhaustive()
    }
}

impl ShareLink {
    /// Build a new item link with its private seed.
    ///
    /// # Errors
    /// The server address is invalid.
    pub fn item(
        server: &str,
        vault: VaultId,
        id: ShareId,
        seed: Zeroizing<[u8; 32]>,
        passphrase: bool,
    ) -> Result<Self> {
        Self::new(server, vault, id, LinkKind::Item { seed, passphrase })
    }

    /// Build a new emergency invitation committed to the issued parcel.
    ///
    /// # Errors
    /// The server address is invalid.
    pub fn emergency(
        server: &str,
        vault: VaultId,
        id: ShareId,
        commitment: [u8; 32],
    ) -> Result<Self> {
        Self::new(server, vault, id, LinkKind::Emergency(commitment))
    }

    /// Build an escrow invitation pinned to the issuing owner's verification key.
    ///
    /// # Errors
    /// The server address is invalid.
    pub fn escrow(server: &str, vault: VaultId, id: ShareId, signer: [u8; 32]) -> Result<Self> {
        Self::new(server, vault, id, LinkKind::Escrow(signer))
    }

    fn new(server: &str, vault: VaultId, id: ShareId, kind: LinkKind) -> Result<Self> {
        Ok(Self {
            server: server_base(server)?,
            vault,
            id,
            kind,
        })
    }

    /// Parse an address without placing the secret fragment in a URL or error.
    ///
    /// # Errors
    /// The address or fragment is invalid.
    pub fn parse(text: &SecretString) -> Result<Self> {
        let text = text.expose_secret().trim();
        if text.len() > 2048 {
            return Err(Error::ShareLink);
        }
        let (landing, fragment) = text.split_once('#').ok_or(Error::ShareLink)?;
        let server = landing.strip_suffix("share/").ok_or(Error::ShareLink)?;
        if !server.ends_with('/') || fragment.len() > 160 {
            return Err(Error::ShareLink);
        }
        let fields: Vec<_> = fragment.split('/').collect();
        let [LINK_VERSION, vault, id, mode, encoded] = fields.as_slice() else {
            return Err(Error::ShareLink);
        };
        let vault = vault.parse().map_err(|_| Error::ShareLink)?;
        let id = id.parse().map_err(|_| Error::ShareLink)?;
        let mut value = Zeroizing::new([0; 32]);
        let bytes =
            Base64UrlUnpadded::decode(encoded, value.as_mut()).map_err(|_| Error::ShareLink)?;
        if bytes.len() != 32 {
            return Err(Error::ShareLink);
        }
        let kind = match *mode {
            "emergency" => LinkKind::Emergency(*value),
            "escrow" => LinkKind::Escrow(*value),
            "open" | "passphrase" => LinkKind::Item {
                seed: value,
                passphrase: *mode == "passphrase",
            },
            _ => return Err(Error::ShareLink),
        };
        Self::new(server, vault, id, kind)
    }

    /// Full link for deliberate delivery to the recipient.
    #[must_use]
    pub fn to_secret(&self) -> SecretString {
        let (mode, value) = match &self.kind {
            LinkKind::Item { seed, passphrase } => (
                if *passphrase { "passphrase" } else { "open" },
                seed.as_ref(),
            ),
            LinkKind::Emergency(commitment) => ("emergency", commitment.as_slice()),
            LinkKind::Escrow(signer) => ("escrow", signer.as_slice()),
        };
        let mut text = format!(
            "{}share/#{LINK_VERSION}/{}/{}/{mode}/",
            self.server, self.vault, self.id,
        );
        let mut buffer = Zeroizing::new([0; 43]);
        if let Ok(encoded) = Base64UrlUnpadded::encode(value, buffer.as_mut()) {
            text.push_str(encoded);
        }
        SecretString::from(text.into_boxed_str())
    }

    #[must_use]
    pub fn id(&self) -> ShareId {
        self.id
    }

    #[must_use]
    pub fn seed(&self) -> Option<&Zeroizing<[u8; 32]>> {
        match &self.kind {
            LinkKind::Item { seed, .. } => Some(seed),
            LinkKind::Emergency(_) | LinkKind::Escrow(_) => None,
        }
    }

    #[must_use]
    pub fn requires_passphrase(&self) -> bool {
        matches!(
            self.kind,
            LinkKind::Item {
                passphrase: true,
                ..
            }
        )
    }

    #[must_use]
    pub fn is_escrow(&self) -> bool {
        matches!(&self.kind, LinkKind::Escrow(_))
    }

    /// Authenticate an emergency envelope using the commitment or pinned signer in its link.
    #[must_use]
    pub fn emergency_wrap(&self, parcel: &Parcel) -> Option<Vec<u8>> {
        match &self.kind {
            LinkKind::Emergency(hash) if parcel.emergency_commitment() == *hash => {
                parcel.wrapped_key.clone()
            }
            LinkKind::Escrow(signer) => parcel.verified_escrow(self.vault, self.id, signer),
            _ => None,
        }
    }

    /// Request emergency access and read the persisted ready time.
    ///
    /// # Errors
    /// Authentication, network or server failure, including unavailable access.
    pub fn request(&self, key: &SigningKey) -> Result<Summary> {
        self.submit(Operation::Request, key)
    }

    /// Fetch a snapshot. The relay atomically checks the delivery policy.
    ///
    /// # Errors
    /// Authentication, network or server failure, including unavailable access.
    pub fn deliver(&self, key: &SigningKey) -> Result<Parcel> {
        let action = if self.seed().is_some() {
            Operation::Open
        } else {
            Operation::Claim
        };
        self.submit(action, key)
    }

    fn submit<T: for<'b> minicbor::Decode<'b, ()>>(
        &self,
        action: Operation,
        key: &SigningKey,
    ) -> Result<T> {
        const OP: &str = "deliver share";
        let server = ServerTransport::for_shares(self.server.as_str(), self.vault)?;
        let operation = match action {
            Operation::Open => "open",
            Operation::Request => "request",
            Operation::Claim => "claim",
        };
        let path = format!("shares/{}/{operation}", self.id);
        let message = action.message(self.vault, self.id);
        let proof = Proof(key.sign(Purpose::ShareDelivery, &message).to_bytes());
        let request = http::cbor(server.http.post(server.url(&path)?), &proof)?;
        let mut bytes = Vec::new();
        let limit = if self.is_escrow() {
            MAX_ESCROW_CIPHERTEXT
        } else {
            MAX_CIPHERTEXT
        } + MAX_ENVELOPE
            + 128;
        http::send(OP, request)?
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Http {
                op: OP,
                reason: "could not read delivery response".into(),
            })?;
        if bytes.len() > limit {
            return Err(Error::Http {
                op: OP,
                reason: "delivery response is too large".into(),
            });
        }
        Ok(wire::decode(&bytes)?)
    }
}

fn server_base(server: &str) -> Result<Url> {
    let api = http::api_base(server)?;
    if !api.username().is_empty() || api.password().is_some() {
        return Err(Error::ServerUrl);
    }
    api.join("../").map_err(|_| Error::ServerUrl)
}

impl ServerTransport {
    /// Connect for share operations with redirects disabled.
    ///
    /// # Errors
    /// The server address or HTTP client configuration is invalid.
    pub fn for_shares(server: &str, vault: VaultId) -> Result<Self> {
        let server = server_base(server)?;
        Self::open(server.as_str(), vault)
    }

    /// # Errors
    /// Authentication, network, policy or server failure.
    pub fn issue_share(&self, issue: &Issue) -> Result<()> {
        let request = http::cbor(self.http.post(self.url("shares")?), issue)?;
        self.authed("issue share", request).map(drop)
    }

    /// # Errors
    /// Authentication, network or server failure.
    pub fn list_shares(&self) -> Result<Vec<Summary>> {
        let response = self.authed("list shares", self.http.get(self.url("shares")?))?;
        http::decode::<Shares>("list shares", response).map(|shares| shares.0)
    }

    /// # Errors
    /// Authentication, network, invalid capsule, or unavailable grant.
    pub fn refresh_escrow(&self, id: ShareId, parcel: &Parcel) -> Result<()> {
        let request = http::cbor(self.http.put(self.url(&format!("shares/{id}"))?), parcel)?;
        self.authed("refresh vault escrow", request).map(drop)
    }

    /// # Errors
    /// Authentication, network or server failure.
    pub fn revoke_share(&self, id: ShareId) -> Result<()> {
        let request = self.http.delete(self.url(&format!("shares/{id}"))?);
        self.authed("revoke share", request).map(drop)
    }
}
