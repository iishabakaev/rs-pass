//! A device-local refresh plan publishes the latest supported vault contents after server sync.
use std::time::Duration;

use minicbor::{Decode, Encode};
use rs_pass_crypto::{
    DataKey, Purpose, SEAL_OVERHEAD, SigningKey, SymmetricKey, seal_emergency_key,
};
use rs_pass_model::{Item, ShareId, VaultId};
use rs_pass_sync_client::{Login, ServerTransport};
use rs_pass_sync_proto::membership::{MemberKey, Role};
use rs_pass_sync_proto::server::sharing::{
    EscrowKey, Issue, MAX_ESCROW_CIPHERTEXT, MAX_VAULT_ITEMS, Parcel, Proof,
};
use rs_pass_sync_proto::{DeviceCert, server as wire};

use super::{Issued, ShareLink, delivery_error, lifetime_ms, sanitize, seal_items};
use crate::store::set_meta;
use crate::{Error, Result, Scope, Vault};

const PLANS: &str = "sharing.escrow";
const HAS_PLANS: &str = "sharing.has-escrow";

#[derive(Encode, Decode)]
struct Plan {
    #[n(0)]
    id: ShareId,
    #[n(1)]
    contact: String,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    signer: [u8; 32],
    #[n(3)]
    server: String,
}

/// Sealed escrow updates prepared while the source vault is unlocked.
pub struct EscrowRefresh {
    server: String,
    vault: VaultId,
    device: SigningKey,
    cert: DeviceCert,
    updates: Vec<(ShareId, Option<Parcel>)>,
}

impl core::fmt::Debug for EscrowRefresh {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EscrowRefresh").finish_non_exhaustive()
    }
}

impl EscrowRefresh {
    /// Publish the prepared data to the relay without holding the unlocked vault.
    ///
    /// # Errors
    /// A network, authorization, or storage failure prevented an update.
    pub fn publish(self) -> Result<()> {
        let login = Login {
            device_id: self.cert.device_id,
            device_key: &self.device,
            cert: self.cert,
        };
        let server = ServerTransport::for_shares(&self.server, self.vault)?.log_in(&login)?;
        for (id, parcel) in self.updates {
            let result = match parcel {
                Some(parcel) => server.refresh_escrow(id, &parcel),
                None => server.revoke_share(id),
            };
            match result.map_err(delivery_error) {
                Ok(()) | Err(Error::ShareUnavailable) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

impl Vault {
    /// Issue a delayed vault escrow and retain its refresh plan on this device.
    ///
    /// # Errors
    /// Owner authorization, invalid policy, size, storage, network or crypto failure.
    pub fn issue_vault_escrow(
        &mut self,
        contact: &MemberKey,
        delay: Duration,
        lifetime: Duration,
    ) -> Result<Issued> {
        let delay_ms = lifetime_ms(delay)?;
        let lifetime_ms = lifetime_ms(lifetime)?;
        if delay_ms >= lifetime_ms || self.member_key().user_id == contact.user_id {
            return Err(Error::ShareInvalid);
        }
        let server = self.share_server()?;
        let transport = self.share_session(&server)?;
        let active = transport.list_shares()?;
        let mut plans = self.escrow_plans()?;
        plans.retain(|plan| {
            plan.server != server
                || active
                    .iter()
                    .any(|share| share.escrow && share.id == plan.id)
        });
        let id = ShareId::new_random();
        let signer = self.keys.user.signing_key().verifying_key().to_bytes();
        let items = self.escrow_items()?;
        let parcel = self.escrow_parcel(id, contact, &items)?;
        plans.push(Plan {
            id,
            contact: contact.to_text(),
            signer,
            server,
        });
        // Retaining the plan first permits a retry after an ambiguous relay response.
        self.local_put(PLANS, &wire::encode(&plans)?)?;
        set_meta(self.store.conn(), HAS_PLANS, &true)?;
        transport.issue_share(&Issue {
            id,
            lifetime_ms,
            verifier: contact.public.signing().to_bytes(),
            parcel,
            openings: 0,
            delay_ms,
            escrow_signer: Some(signer),
        })?;
        let address = &plans.last().ok_or(Error::Format)?.server;
        let link = ShareLink::escrow(address, self.id(), id, signer)?;
        Ok(Issued {
            id,
            link: link.to_secret(),
        })
    }

    /// Prepare refreshes after the server round has merged incoming changes.
    ///
    /// # Errors
    /// The latest vault state could not be prepared for backup.
    pub fn prepare_escrow_refresh(&self) -> Result<Option<EscrowRefresh>> {
        let Some(server) = self.sync_server()? else {
            return Ok(None);
        };
        let mut plans = self.escrow_plans()?;
        plans.retain(|plan| plan.server == server);
        if plans.is_empty() || self.my_role()? != Some(Role::Owner) {
            return Ok(None);
        }
        let signer = self.keys.user.signing_key().verifying_key().to_bytes();
        let items = if plans.iter().any(|p| p.signer == signer) {
            self.escrow_items()?
        } else {
            Vec::new()
        };
        let mut updates = Vec::with_capacity(plans.len());
        for plan in plans {
            let parcel = if plan.signer == signer {
                let contact = MemberKey::parse(&plan.contact)?;
                Some(self.escrow_parcel(plan.id, &contact, &items)?)
            } else {
                None
            };
            updates.push((plan.id, parcel));
        }
        Ok(Some(EscrowRefresh {
            server,
            vault: self.id(),
            device: self.keys.device.duplicate(),
            cert: self.own_cert()?,
            updates,
        }))
    }

    fn escrow_plans(&self) -> Result<Vec<Plan>> {
        if !self.store.meta::<bool>(HAS_PLANS)?.unwrap_or(false) {
            return Ok(Vec::new());
        }
        let bytes = self.local_get(PLANS)?.ok_or(Error::ShareInvalid)?;
        Ok(wire::decode(&bytes)?)
    }

    fn escrow_items(&self) -> Result<Vec<Item>> {
        let active = self.list(Scope::Active)?;
        let mut items = Vec::with_capacity(active.len().min(MAX_VAULT_ITEMS));
        let mut size = SEAL_OVERHEAD;
        for index in active {
            let mut item = self.get(index.id)?;
            if sanitize(&mut item, true).is_err() {
                continue;
            }
            size = size.saturating_add(minicbor::len(&item));
            if items.len() == MAX_VAULT_ITEMS || size > MAX_ESCROW_CIPHERTEXT {
                return Err(Error::ShareSize);
            }
            items.push(item);
        }
        Ok(items)
    }

    fn escrow_parcel(&self, id: ShareId, contact: &MemberKey, items: &[Item]) -> Result<Parcel> {
        let key = DataKey::generate()?;
        let wrapped = seal_emergency_key(&contact.public, &key, id.as_bytes())?;
        let mut parcel = seal_items(items, id, &key, None, MAX_ESCROW_CIPHERTEXT)?;
        let message = parcel.escrow_message(self.id(), id, &wrapped);
        let signature = self
            .keys
            .user
            .signing_key()
            .sign(Purpose::EmergencyEscrow, &message);
        parcel.wrapped_key = Some(wire::encode(&EscrowKey {
            wrapped,
            signature: Proof(signature.to_bytes()),
        })?);
        Ok(parcel)
    }
}
