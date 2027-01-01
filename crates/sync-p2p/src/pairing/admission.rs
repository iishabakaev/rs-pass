//! Attempt quota and authenticated peer reservation for one typed offer.

use super::{Arc, Error, Instant, PairingSecret, PakeRegistration, Pending, Result, VaultId};

pub(super) const TYPED_ATTEMPTS: u8 = 5;

pub(super) struct TypedOffer {
    pub(super) registration: Arc<PakeRegistration>,
    pub(super) remaining: u8,
}

impl Pending {
    /// Charge the entire offer, including incomplete exchanges. Replacing it creates a new verifier.
    pub(crate) fn charge_typed_attempt(&self, invitation: bool) -> Result<Arc<PakeRegistration>> {
        let mut guard = self.state.lock().map_err(|_| Error::Pairing("lock"))?;
        let offer = guard
            .as_mut()
            .filter(|s| {
                Instant::now() < s.expires
                    && s.joiner.is_none()
                    && s.invitation.is_some() == invitation
            })
            .and_then(|s| s.typed.as_mut())
            .filter(|o| o.remaining > 0)
            .ok_or(Error::Pairing("typed offer unavailable"))?;
        offer.remaining -= 1;
        Ok(Arc::clone(&offer.registration))
    }

    pub(crate) fn accept_typed(
        &self,
        registration: &Arc<PakeRegistration>,
        remote: [u8; 32],
        secret: PairingSecret,
    ) -> Result<VaultId> {
        let mut guard = self.state.lock().map_err(|_| Error::Pairing("lock"))?;
        let state = guard
            .as_mut()
            .filter(|s| {
                Instant::now() < s.expires
                    && s.joiner.is_none()
                    && s.typed
                        .as_ref()
                        .is_some_and(|t| Arc::ptr_eq(&t.registration, registration))
            })
            .ok_or(Error::Pairing("typed offer unavailable"))?;
        state.secret = secret;
        state.joiner = Some(remote);
        state.typed = None;
        Ok(state.vault)
    }
}
