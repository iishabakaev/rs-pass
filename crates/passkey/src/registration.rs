//! `navigator.credentials.create`: new site-selected passkey, `none` attestation. From page options
//! (desktop bridge) or from a request the OS already checked (mobile providers).

use passkey_crypto::iana::{Algorithm, EnumI64};
use passkey_crypto::rust_crypto::{RustCryptoBackend, RustCryptoPublicKey};
use passkey_crypto::{CryptoBackend, Pkcs8, PublicKeyT, SecretKeyT};
use passkey_types::ctap2::{Aaguid, AttestedCredentialData, AuthenticatorData, Flags};
use passkey_types::encoding::base64url;
use passkey_types::webauthn::{
    AuthenticationExtensionsClientOutputs, AuthenticatorSelectionCriteria, ClientDataType,
    CredentialPropertiesOutput, PublicKeyCredentialCreationOptions, PublicKeyCredentialType,
    ResidentKeyRequirement, UserVerificationRequirement,
};
use rs_pass_model::{Passkey, SecretBytes, Timestamp};
use serde::{Deserialize, Serialize};

use crate::ceremony::{self, ATTACHMENT, PUBLIC_KEY, TRANSPORT};
use crate::origin::resolve_rp_id;
use crate::{Error, Origin, Result};

/// 128 random bits.
const CREDENTIAL_ID_LEN: usize = 16;
/// `WebAuthn`: user handle is 1..=64 bytes.
const USER_HANDLE_MAX: usize = 64;
/// rs-pass as a passkey provider, `591c26d4-8cb4-4009-a113-4d54a4dee2c1`: sites name the passkey
/// by it (`docs/tech/crypto.md` § Passkeys). Never changes.
const AAGUID: [u8; 16] = [
    0x59, 0x1c, 0x26, 0xd4, 0x8c, 0xb4, 0x40, 0x09, 0xa1, 0x13, 0x4d, 0x54, 0xa4, 0xde, 0xe2, 0xc1,
];

/// Creates a passkey for `PublicKeyCredentialCreationOptionsJSON` from a page at `origin`.
/// `exclude` = passkeys the caller holds for this RP (see [`crate::rp_id_for`]); one listed in
/// `excludeCredentials` fails with [`Error::Exists`]. Returns the passkey to store and
/// `RegistrationResponseJSON`.
///
/// # Errors
/// [`Error::Invalid`], [`Error::UrlMismatch`], [`Error::Unsupported`], [`Error::Exists`],
/// [`Error::UserVerification`].
pub fn create(
    origin: &Origin,
    options_json: &str,
    exclude: &[&Passkey],
    user_verified: bool,
    now: Timestamp,
) -> Result<(Passkey, String)> {
    let options: PublicKeyCredentialCreationOptions = ceremony::parse(options_json)?;
    let rp_id = resolve_rp_id(origin, options.rp.id.as_deref())?;
    let algorithm = if options.pub_key_cred_params.is_empty() {
        // passkey-types skips unknown entries. Only a genuinely empty offer gets the default.
        #[derive(Deserialize)]
        struct Offers {
            #[serde(rename = "pubKeyCredParams")]
            params: Vec<serde::de::IgnoredAny>,
        }
        if !ceremony::parse::<Offers>(options_json)?.params.is_empty() {
            return Err(Error::Unsupported);
        }
        Algorithm::ES256
    } else {
        options
            .pub_key_cred_params
            .iter()
            .filter(|param| param.ty == PublicKeyCredentialType::PublicKey)
            .map(|param| param.alg)
            .find(|&algorithm| supported(algorithm))
            .ok_or(Error::Unsupported)?
    };
    let excluded = options.exclude_credentials.iter().flatten().any(|d| {
        exclude
            .iter()
            .any(|p| p.rp_id == rp_id && p.credential_id == *d.id)
    });
    if excluded {
        return Err(Error::Exists);
    }
    if options.user.id.is_empty() || options.user.id.len() > USER_HANDLE_MAX {
        return Err(Error::Invalid("user.id"));
    }
    let selection = options.authenticator_selection.unwrap_or_default();
    let flags = ceremony::flags(selection.user_verification, user_verified)?;
    let discoverable = discoverable(&selection);
    let client = ceremony::client_data(ClientDataType::Create, &options.challenge, origin)?;
    let credential = Credential::new(&rp_id, flags, algorithm)?;

    let cred_props = options
        .extensions
        .and_then(|e| e.cred_props)
        .unwrap_or(false);
    let json = response_json(
        &credential,
        &client.json,
        cred_props.then_some(discoverable),
    )?;
    let display_name = Some(options.user.display_name).filter(|n| !n.is_empty());
    let passkey = Passkey {
        rp_id,
        user_handle: options.user.id.to_vec(),
        user_name: options.user.name,
        user_display_name: display_name,
        credential_id: credential.id,
        private_key: credential.private_key,
        sign_count: 0,
        created: now,
        discoverable,
    };
    Ok((passkey, json))
}

/// A registration the OS hands a credential provider: it built the client data and checked
/// that the calling site or app may use `rp_id`.
#[derive(Debug, Clone, Copy)]
pub struct OsCreation<'a> {
    pub rp_id: &'a str,
    pub user_handle: &'a [u8],
    pub user_name: &'a str,
    /// COSE algorithms the RP accepts; empty = the `WebAuthn` default (incl. ES256).
    pub algorithms: &'a [i64],
    /// `excludeCredentials` ids.
    pub excluded: &'a [Vec<u8>],
    pub user_verification_required: bool,
    /// The user confirmed this registration; false for a conditional create (passkey upgrade
    /// after a password fill), which sets neither UP nor UV.
    pub user_present: bool,
    /// Counts only with `user_present`.
    pub user_verified: bool,
}

/// What the OS returns to the RP: credential id and `none` attestation object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashRegistration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// Creates a discoverable passkey for `request`. `held` = passkeys the caller holds for this
/// RP; one listed in `excluded` fails with [`Error::Exists`].
///
/// # Errors
/// [`Error::Invalid`], [`Error::Unsupported`], [`Error::Exists`], [`Error::UserVerification`].
pub fn create_for_os(
    request: &OsCreation<'_>,
    held: &[&Passkey],
    now: Timestamp,
) -> Result<(Passkey, HashRegistration)> {
    let algorithm = if request.algorithms.is_empty() {
        Algorithm::ES256
    } else {
        request
            .algorithms
            .iter()
            .filter_map(|&id| Algorithm::from_i64(id))
            .find(|&algorithm| supported(algorithm))
            .ok_or(Error::Unsupported)?
    };
    let excluded = held
        .iter()
        .any(|p| p.rp_id == request.rp_id && request.excluded.contains(&p.credential_id));
    if excluded {
        return Err(Error::Exists);
    }
    if request.user_handle.is_empty() || request.user_handle.len() > USER_HANDLE_MAX {
        return Err(Error::Invalid("user handle"));
    }
    let requirement = if request.user_verification_required {
        UserVerificationRequirement::Required
    } else {
        UserVerificationRequirement::Preferred
    };
    let verified = request.user_present && request.user_verified;
    let mut flags = ceremony::flags(requirement, verified)?;
    if !request.user_present {
        flags.remove(Flags::UP);
    }
    let credential = Credential::new(request.rp_id, flags, algorithm)?;
    let registration = HashRegistration {
        credential_id: credential.id.clone(),
        attestation_object: attestation_object(&credential.auth_data)?,
    };
    let passkey = Passkey {
        rp_id: request.rp_id.to_owned(),
        user_handle: request.user_handle.to_vec(),
        user_name: request.user_name.to_owned(),
        user_display_name: None,
        credential_id: credential.id,
        private_key: credential.private_key,
        sign_count: 0,
        created: now,
        discoverable: true,
    };
    Ok((passkey, registration))
}

fn supported(algorithm: Algorithm) -> bool {
    matches!(
        algorithm,
        Algorithm::ES256 | Algorithm::EdDSA | Algorithm::Ed25519
    )
}

/// Fresh key pair with its attested authenticator data.
struct Credential {
    algorithm: Algorithm,
    id: Vec<u8>,
    auth_data: Vec<u8>,
    /// `SubjectPublicKeyInfo` DER.
    public_key: Vec<u8>,
    private_key: SecretBytes,
}

impl Credential {
    fn new(rp_id: &str, flags: Flags, algorithm: Algorithm) -> Result<Self> {
        let key = RustCryptoBackend
            .generate_key(algorithm)
            .map_err(|_| Error::Invalid("key generation"))?;
        let private_key =
            SecretBytes::from(key.to_pkcs8().map_err(|_| Error::Invalid("private key"))?);
        let mut id = vec![0; CREDENTIAL_ID_LEN];
        getrandom::fill(&mut id).map_err(|_| Error::Invalid("random source"))?;
        let mut public = key.public_key().to_cose_key();
        // RustCrypto exports Ed25519 with the generic EdDSA label. Keep the RP's chosen ID.
        public.alg = Some(algorithm.into());
        let public_key = RustCryptoPublicKey::der_from_cose_key(&public)
            .map_err(|_| Error::Invalid("public key"))?;
        let attested = AttestedCredentialData::new(Aaguid::from(AAGUID), id.clone(), public)
            .map_err(|_| Error::Invalid("credential id"))?;
        let auth_data = AuthenticatorData::new(rp_id, Some(0), &RustCryptoBackend)
            .set_flags(flags)
            .set_attested_credential_data(attested)
            .to_vec();
        Ok(Self {
            algorithm,
            id,
            auth_data,
            public_key,
            private_key,
        })
    }
}

/// `WebAuthn` § createCredential: `residentKey` wins; absent, legacy `requireResidentKey`.
fn discoverable(selection: &AuthenticatorSelectionCriteria) -> bool {
    match selection.resident_key {
        Some(ResidentKeyRequirement::Discouraged) => false,
        Some(ResidentKeyRequirement::Preferred | ResidentKeyRequirement::Required) => true,
        None => selection.require_resident_key,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RegistrationResponse {
    id: String,
    raw_id: String,
    #[serde(rename = "type")]
    ty: &'static str,
    response: AttestationResponse,
    authenticator_attachment: &'static str,
    client_extension_results: AuthenticationExtensionsClientOutputs,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AttestationResponse {
    #[serde(rename = "clientDataJSON")]
    client_data_json: String,
    authenticator_data: String,
    transports: [&'static str; 1],
    public_key: String,
    public_key_algorithm: i64,
    attestation_object: String,
}

fn response_json(
    credential: &Credential,
    client_data_json: &str,
    cred_props: Option<bool>,
) -> Result<String> {
    let id = base64url(&credential.id);
    let response = RegistrationResponse {
        raw_id: id.clone(),
        id,
        ty: PUBLIC_KEY,
        response: AttestationResponse {
            client_data_json: base64url(client_data_json.as_bytes()),
            authenticator_data: base64url(&credential.auth_data),
            transports: [TRANSPORT],
            public_key: base64url(&credential.public_key),
            public_key_algorithm: credential.algorithm.to_i64(),
            attestation_object: base64url(&attestation_object(&credential.auth_data)?),
        },
        authenticator_attachment: ATTACHMENT,
        client_extension_results: AuthenticationExtensionsClientOutputs {
            cred_props: cred_props.map(|rk| CredentialPropertiesOutput {
                discoverable: Some(rk),
            }),
            prf: None,
        },
    };
    serde_json::to_string(&response).map_err(|_| Error::Invalid("response"))
}

/// `{"fmt": "none", "attStmt": {}, "authData": bytes}` (`WebAuthn` § 6.5.4).
fn attestation_object(auth_data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(auth_data.len() + 32);
    let mut e = minicbor::Encoder::new(&mut out);
    e.map(3)
        .and_then(|e| e.str("fmt")?.str("none"))
        .and_then(|e| e.str("attStmt")?.map(0))
        .and_then(|e| e.str("authData")?.bytes(auth_data))
        .map_err(|_| Error::Invalid("attestation object"))?;
    Ok(out)
}
