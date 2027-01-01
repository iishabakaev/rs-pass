//! Parts shared by registration and assertion: option parsing, client data, flags.

use passkey_types::ctap2::Flags;
use passkey_types::encoding::base64url;
use passkey_types::webauthn::{ClientDataType, UserVerificationRequirement};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use crate::{Error, Origin, Result};

/// `authenticatorAttachment` and the single transport: the authenticator lives in the desktop.
pub(crate) const ATTACHMENT: &str = "platform";
pub(crate) const TRANSPORT: &str = "internal";
pub(crate) const PUBLIC_KEY: &str = "public-key";

pub(crate) fn parse<T: DeserializeOwned>(options_json: &str) -> Result<T> {
    serde_json::from_str(options_json).map_err(|_| Error::Invalid("options"))
}

/// `clientDataJSON` and its SHA-256, signed by the authenticator.
pub(crate) struct ClientData {
    pub json: String,
    pub hash: [u8; 32],
}

/// `CollectedClientData` in limited-verification order (`WebAuthn` § 5.8.1.1).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Collected<'a> {
    #[serde(rename = "type")]
    ty: ClientDataType,
    challenge: String,
    origin: &'a str,
    cross_origin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    top_origin: Option<&'a str>,
}

pub(crate) fn client_data(
    ty: ClientDataType,
    challenge: &[u8],
    origin: &Origin,
) -> Result<ClientData> {
    let data = Collected {
        ty,
        challenge: base64url(challenge),
        origin: origin.as_str(),
        cross_origin: origin.top_origin().is_some(),
        top_origin: origin.top_origin(),
    };
    let json = serde_json::to_string(&data).map_err(|_| Error::Invalid("client data"))?;
    let hash = Sha256::digest(json.as_bytes()).into();
    Ok(ClientData { json, hash })
}

/// Authenticator data flags. User presence is the prompt click; verification is an unlocked
/// vault. Synced passkeys: backup eligible and backed up.
///
/// # Errors
/// [`Error::UserVerification`] if the RP requires verification the caller did not perform.
pub(crate) fn flags(
    requirement: UserVerificationRequirement,
    user_verified: bool,
) -> Result<Flags> {
    if requirement == UserVerificationRequirement::Required && !user_verified {
        return Err(Error::UserVerification);
    }
    let mut flags = Flags::UP | Flags::BE | Flags::BS;
    if user_verified && requirement != UserVerificationRequirement::Discouraged {
        flags |= Flags::UV;
    }
    Ok(flags)
}
