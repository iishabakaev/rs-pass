//! `WebAuthn` client and authenticator for passkeys stored in logins
//! (`docs/tech/browser-extension.md` § Passkeys, `docs/product/item-types.md`).
//!
//! Sync, no I/O, no vault access: the caller passes the page origin, the relying party's
//! options (`WebAuthn` Level 3 JSON form, binary fields base64url) and the passkeys it holds;
//! it gets back response JSON and the passkey to store. ES256 or Ed25519, attestation `none`.
//!
//! Built on `passkey-types` (option parsing, authenticator data) and `passkey-crypto` (keys).
//! `passkey-client`/`passkey-authenticator` are not used: their API is async over credential
//! store traits, and RP ID rules must stay with `rs-pass-autofill`'s PSL.

mod assertion;
mod ceremony;
mod origin;
mod registration;

pub use assertion::{HashAssertion, allowed_credential_ids, get, get_with_client_hash};
pub use origin::{Origin, check_rp_id, origin_of, rp_id_for};
pub use registration::{HashRegistration, OsCreation, create, create_for_os};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Page is not `https` (nor `http://localhost`, `http://127.0.0.1`).
    #[error("origin is not secure")]
    InsecureOrigin,
    /// RP ID is not the origin host or a registrable suffix of it.
    #[error("relying party id is not valid for the origin")]
    UrlMismatch,
    /// A credential in `excludeCredentials` is already stored.
    #[error("a passkey for this account already exists")]
    Exists,
    /// The passkey is for another RP ID or not allowed by `allowCredentials`.
    #[error("passkey not allowed by the request")]
    NotFound,
    /// `pubKeyCredParams` offers no supported credential algorithm.
    #[error("no supported algorithm offered")]
    Unsupported,
    /// `userVerification: required` without a verified user.
    #[error("user verification required")]
    UserVerification,
    /// Malformed options or stored passkey. Names the part, never values.
    #[error("invalid {0}")]
    Invalid(&'static str),
}

pub type Result<T, E = Error> = core::result::Result<T, E>;
