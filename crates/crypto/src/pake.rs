//! OPAQUE bootstrap for a typed Direct pairing code (RFC 9807). Nothing is persisted.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use opaque_ke::hybrid_array::{Array, ArraySize, typenum::Unsigned as _};
use opaque_ke::{
    CipherSuite, ClientLogin, ClientLoginFinishParameters, ClientRegistration,
    ClientRegistrationFinishParameters, CredentialFinalization, CredentialRequest,
    CredentialResponse, Identifiers, Ristretto255, ServerLogin, ServerLoginParameters,
    ServerRegistration, ServerSetup, TripleDh,
};
use rand::{RngExt as _, rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, KdfParams, PairingSecret, Result};

const SUITE_ID: &[u8] = b"rs-pass/v1/typed-pair";
const KEY_INFO: &[u8] = b"rs-pass/v1/typed-pair/secret";

struct Suite;

impl CipherSuite for Suite {
    type OprfCs = Ristretto255;
    type KeyExchange = TripleDh<Ristretto255, Sha512>;
    type Ksf = PairKsf;
}

// Adapt the workspace Argon2id to opaque-ke's KSF API. OPAQUE salts the randomized
// password with its OPRF; the library's Argon2 KSF uses a fixed 16-byte zero salt.
#[derive(Default)]
struct PairKsf;

impl opaque_ke::ksf::Ksf for PairKsf {
    fn hash<L: ArraySize>(
        &self,
        mut input: Array<u8, L>,
    ) -> core::result::Result<Array<u8, L>, opaque_ke::errors::InternalError> {
        let cost = KdfParams::V1;
        let mut out = Array::default();
        let result = Params::new(
            cost.m_cost_kib(),
            cost.t_cost(),
            cost.p_cost(),
            Some(input.len()),
        )
        .and_then(|params| {
            Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(&input, &[0; 16], &mut out)
        });
        input.as_mut_slice().zeroize();
        if result.is_err() {
            out.as_mut_slice().zeroize();
            return Err(opaque_ke::errors::InternalError::KsfError);
        }
        Ok(out)
    }
}

fn identifiers(server: &[u8; 32]) -> Identifiers<'_> {
    Identifiers {
        client: Some(SUITE_ID),
        server: Some(server),
    }
}

/// Both sides use the OPAQUE session key only after peer authentication. The outer channel's
/// TLS exporter, labelled with both endpoint IDs, is the OPAQUE transcript context.
fn secret(key: &mut [u8]) -> Result<PairingSecret> {
    let mut out = Zeroizing::new([0; 32]);
    let result = Hkdf::<Sha256>::new(None, key).expand(KEY_INFO, out.as_mut());
    key.zeroize();
    result.map_err(|_| Error::Kdf)?;
    Ok(PairingSecret::from_bytes(&out))
}

/// Volatile registration for one offer and one independently random eight-digit PIN.
pub struct PakeRegistration {
    setup: ServerSetup<Suite>,
    record: ServerRegistration<Suite>,
    endpoint: [u8; 32],
}

/// Server-side state for one bounded OPAQUE attempt on a specific TLS connection.
pub struct PakeAttempt {
    state: ServerLogin<Suite>,
    endpoint: [u8; 32],
    binding: Zeroizing<[u8; 32]>,
}

/// Client-side state for one request. The caller retains the typed PIN until finish.
pub struct PakeClient(ClientLogin<Suite>);

impl core::fmt::Debug for PakeRegistration {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PakeRegistration(..)")
    }
}

impl core::fmt::Debug for PakeClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PakeClient(..)")
    }
}

impl core::fmt::Debug for PakeAttempt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PakeAttempt(..)")
    }
}

impl PakeRegistration {
    /// Generate a one-time PIN and enroll it entirely on the offering device.
    ///
    /// # Errors
    /// [`Error::Kdf`] on a cryptographic setup failure.
    pub fn generate(endpoint: [u8; 32]) -> Result<(Self, Zeroizing<String>)> {
        let mut rng = UnwrapErr(SysRng);
        let pin = Zeroizing::new(format!("{:08}", rng.random_range(0..100_000_000u32)));
        let setup = ServerSetup::<Suite>::new(&mut rng);
        let started =
            ClientRegistration::<Suite>::start(&mut rng, pin.as_bytes()).map_err(|_| Error::Kdf)?;
        let response = ServerRegistration::start(&setup, started.message, &endpoint)
            .map_err(|_| Error::Kdf)?;
        let mut enrolled = started
            .state
            .finish(
                &mut rng,
                pin.as_bytes(),
                response.message,
                ClientRegistrationFinishParameters::new(identifiers(&endpoint), None),
            )
            .map_err(|_| Error::Kdf)?;
        enrolled.export_key.as_mut_slice().zeroize();
        let record = ServerRegistration::finish(enrolled.message);
        Ok((
            Self {
                setup,
                record,
                endpoint,
            },
            pin,
        ))
    }

    /// Answer a client's first message. The caller charges its attempt before calling.
    ///
    /// # Errors
    /// [`Error::Decrypt`] for an invalid OPAQUE request.
    pub fn begin(&self, ke1: &[u8], binding: &[u8; 32]) -> Result<(PakeAttempt, Vec<u8>)> {
        if ke1.len() != opaque_ke::CredentialRequestLen::<Suite>::USIZE {
            return Err(Error::Decrypt);
        }
        let message = CredentialRequest::deserialize(ke1).map_err(|_| Error::Decrypt)?;
        let result = ServerLogin::start(
            &mut UnwrapErr(SysRng),
            &self.setup,
            Some(self.record.clone()),
            message,
            &self.endpoint,
            ServerLoginParameters {
                context: Some(binding),
                identifiers: identifiers(&self.endpoint),
            },
        )
        .map_err(|_| Error::Decrypt)?;
        Ok((
            PakeAttempt {
                state: result.state,
                endpoint: self.endpoint,
                binding: Zeroizing::new(*binding),
            },
            result.message.serialize().to_vec(),
        ))
    }
}

impl PakeAttempt {
    /// Authenticate the client before installing the new pairing secret.
    ///
    /// # Errors
    /// [`Error::Decrypt`] on failed authentication.
    pub fn finish(self, ke3: &[u8]) -> Result<PairingSecret> {
        if ke3.len() != opaque_ke::CredentialFinalizationLen::<Suite>::USIZE {
            return Err(Error::Decrypt);
        }
        let finalization = CredentialFinalization::deserialize(ke3).map_err(|_| Error::Decrypt)?;
        let mut complete = self
            .state
            .finish(
                finalization,
                ServerLoginParameters {
                    context: Some(self.binding.as_ref()),
                    identifiers: identifiers(&self.endpoint),
                },
            )
            .map_err(|_| Error::Decrypt)?;
        secret(complete.session_key.as_mut_slice())
    }
}

impl PakeClient {
    /// Start an attempt without disclosing the PIN.
    ///
    /// # Errors
    /// [`Error::Decrypt`] for a malformed code or OPAQUE failure.
    pub fn begin(pin: &str) -> Result<(Self, Vec<u8>)> {
        if pin.len() != 8 || !pin.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::Decrypt);
        }
        let result = ClientLogin::<Suite>::start(&mut UnwrapErr(SysRng), pin.as_bytes())
            .map_err(|_| Error::Decrypt)?;
        Ok((Self(result.state), result.message.serialize().to_vec()))
    }

    /// Authenticate the offerer and obtain the confirmation for this connection.
    ///
    /// # Errors
    /// [`Error::Decrypt`] if the code, endpoint or TLS binding differs.
    pub fn finish(
        self,
        pin: &str,
        server: &[u8; 32],
        binding: &[u8; 32],
        ke2: &[u8],
    ) -> Result<(PairingSecret, Vec<u8>)> {
        if ke2.len() != opaque_ke::CredentialResponseLen::<Suite>::USIZE {
            return Err(Error::Decrypt);
        }
        let message = CredentialResponse::deserialize(ke2).map_err(|_| Error::Decrypt)?;
        let mut complete = self
            .0
            .finish(
                &mut UnwrapErr(SysRng),
                pin.as_bytes(),
                message,
                ClientLoginFinishParameters::new(Some(binding), identifiers(server), None),
            )
            .map_err(|_| Error::Decrypt)?;
        complete.export_key.as_mut_slice().zeroize();
        Ok((
            secret(complete.session_key.as_mut_slice())?,
            complete.message.serialize().to_vec(),
        ))
    }
}

#[cfg(test)]
mod tests;
