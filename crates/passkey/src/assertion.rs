//! `navigator.credentials.get`: assertion with a stored passkey.

use passkey_crypto::rust_crypto::{RustCryptoBackend, RustCryptoSecretKey};
use passkey_crypto::{Pkcs8, SecretKeyT};
use passkey_types::ctap2::{AuthenticatorData, Flags};
use passkey_types::encoding::base64url;
use passkey_types::webauthn::{
    AuthenticationExtensionsClientOutputs, ClientDataType, PublicKeyCredentialRequestOptions,
    UserVerificationRequirement,
};
use rs_pass_model::Passkey;
use serde::Serialize;

use crate::ceremony::{self, ATTACHMENT, PUBLIC_KEY};
use crate::origin::resolve_rp_id;
use crate::{Error, Origin, Result};

/// `allowCredentials` ids of `PublicKeyCredentialRequestOptionsJSON`; empty = any discoverable
/// passkey of the RP.
///
/// # Errors
/// [`Error::Invalid`] on malformed options.
pub fn allowed_credential_ids(options_json: &str) -> Result<Vec<Vec<u8>>> {
    let options: PublicKeyCredentialRequestOptions = ceremony::parse(options_json)?;
    Ok(options
        .allow_credentials
        .into_iter()
        .flatten()
        .map(|d| d.id.to_vec())
        .collect())
}

/// Signs `PublicKeyCredentialRequestOptionsJSON` from a page at `origin` with `passkey`.
/// Returns `AuthenticationResponseJSON`. The signature counter is reported as stored and never
/// incremented: 0 = "not supported" for passkeys created here (synced passkeys used on several
/// devices cannot keep one counter); imported ones keep their last value.
///
/// # Errors
/// [`Error::Invalid`], [`Error::UrlMismatch`], [`Error::NotFound`] (other RP ID, not in
/// `allowCredentials`, or not discoverable with an empty list), [`Error::UserVerification`].
pub fn get(
    origin: &Origin,
    options_json: &str,
    passkey: &Passkey,
    user_verified: bool,
) -> Result<String> {
    let options: PublicKeyCredentialRequestOptions = ceremony::parse(options_json)?;
    let rp_id = resolve_rp_id(origin, options.rp_id.as_deref())?;
    let allowed = options.allow_credentials.unwrap_or_default();
    let permitted = if allowed.is_empty() {
        passkey.discoverable
    } else {
        allowed.iter().any(|d| *d.id == passkey.credential_id)
    };
    if passkey.rp_id != rp_id || !permitted {
        return Err(Error::NotFound);
    }
    let flags = ceremony::flags(options.user_verification, user_verified)?;
    let client = ceremony::client_data(ClientDataType::Get, &options.challenge, origin)?;
    let (auth_data, signature) = sign(&rp_id, &client.hash, passkey, flags)?;

    let id = base64url(&passkey.credential_id);
    let response = AuthenticationResponse {
        raw_id: id.clone(),
        id,
        ty: PUBLIC_KEY,
        response: AssertionResponse {
            client_data_json: base64url(client.json.as_bytes()),
            authenticator_data: base64url(&auth_data),
            signature: base64url(&signature),
            user_handle: Some(base64url(&passkey.user_handle)).filter(|h| !h.is_empty()),
        },
        authenticator_attachment: ATTACHMENT,
        client_extension_results: AuthenticationExtensionsClientOutputs::default(),
    };
    serde_json::to_string(&response).map_err(|_| Error::Invalid("response"))
}

/// Assertion over a client data hash computed by the OS (mobile credential providers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashAssertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    /// Empty if the passkey has none.
    pub user_handle: Vec<u8>,
}

/// Signs `client_data_hash` (SHA-256 of `clientDataJSON`, built by the OS) for `rp_id` with
/// `passkey`. Flags and counter as [`get`]: UP always, UV if `user_verified`, BE + BS. The
/// caller checks that the OS-reported origin may use `rp_id`.
///
/// # Errors
/// [`Error::NotFound`] if `rp_id` is not the passkey's; [`Error::Invalid`] if the hash is not
/// 32 bytes or the stored key is malformed.
pub fn get_with_client_hash(
    rp_id: &str,
    client_data_hash: &[u8],
    passkey: &Passkey,
    user_verified: bool,
) -> Result<HashAssertion> {
    if passkey.rp_id != rp_id {
        return Err(Error::NotFound);
    }
    let hash: &[u8; 32] = client_data_hash
        .try_into()
        .map_err(|_| Error::Invalid("client data hash"))?;
    let flags = ceremony::flags(UserVerificationRequirement::Preferred, user_verified)?;
    let (authenticator_data, signature) = sign(rp_id, hash, passkey, flags)?;
    Ok(HashAssertion {
        credential_id: passkey.credential_id.clone(),
        authenticator_data,
        signature,
        user_handle: passkey.user_handle.clone(),
    })
}

/// Authenticator data with the stored counter, and the credential signature over it || `client_hash`.
fn sign(
    rp_id: &str,
    client_hash: &[u8; 32],
    passkey: &Passkey,
    flags: Flags,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let auth_data = AuthenticatorData::new(rp_id, Some(passkey.sign_count), &RustCryptoBackend)
        .set_flags(flags)
        .to_vec();
    let mut key = RustCryptoSecretKey::from_pkcs8(passkey.private_key.expose())
        .map_err(|_| Error::Invalid("stored private key"))?;
    let mut signed = auth_data.clone();
    signed.extend_from_slice(client_hash);
    let signature = key.sign(&signed);
    Ok((auth_data, signature))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthenticationResponse {
    id: String,
    raw_id: String,
    #[serde(rename = "type")]
    ty: &'static str,
    response: AssertionResponse,
    authenticator_attachment: &'static str,
    client_extension_results: AuthenticationExtensionsClientOutputs,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AssertionResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    authenticator_data: String,
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_handle: Option<String>,
}
