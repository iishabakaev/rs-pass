//! Optional exact-email directory on an account-aware sync server.

use minicbor::{Decode, Encode};

/// Relative route under an attached vault, for GET capability and authenticated POST lookup.
pub const ROUTE: &str = "account-discovery";
pub const VERSION: u8 = 1;
pub const MAX_EMAIL_BYTES: usize = 254;

#[derive(Debug, Encode, Decode)]
#[cbor(map)]
pub struct Capability {
    #[n(0)]
    pub version: u8,
}

#[derive(Encode, Decode)]
#[cbor(map)]
pub struct LookupRequest<'a> {
    #[n(0)]
    pub email: &'a str,
}

impl core::fmt::Debug for LookupRequest<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LookupRequest(..)")
    }
}

#[derive(Encode, Decode)]
#[cbor(map)]
pub struct LookupResponse {
    #[n(0)]
    pub member_key: String,
}

impl core::fmt::Debug for LookupResponse {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("LookupResponse(..)")
    }
}

/// Keep exact spelling and case; reject malformed or oversized inputs before network I/O.
#[must_use]
pub fn valid_email(email: &str) -> bool {
    email.len() <= MAX_EMAIL_BYTES
        && !email.chars().any(|c| c.is_whitespace() || c.is_control())
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
}
