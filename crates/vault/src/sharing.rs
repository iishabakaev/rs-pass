//! Client-side snapshot sharing. Only ciphertext and public authorization material leave the vault.

mod escrow;

pub use escrow::EscrowRefresh;
use std::time::Duration;

use rs_pass_crypto::{
    Aad, DataKey, SEAL_OVERHEAD, SigningKey, SymmetricKey, open, open_emergency_key, seal,
    seal_emergency_key, share_link_keys,
};
use rs_pass_model::{Attachments, CustomKind, Item, ItemId, ItemKind, ShareId};
use rs_pass_sync_client::{Login, ServerTransport};
use rs_pass_sync_proto::membership::MemberKey;
use rs_pass_sync_proto::server::sharing::{
    Issue, MAX_CIPHERTEXT, MAX_ESCROW_CIPHERTEXT, MAX_ITEMS, MAX_LIFETIME_MS, MAX_OPENINGS,
    MAX_VAULT_ITEMS, Parcel,
};
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::{Error, Result, Vault};

pub use rs_pass_sync_client::ShareLink;
pub use rs_pass_sync_proto::server::sharing::Summary;

/// An issued share, with the link separated from the owner-facing identifier.
#[derive(Debug)]
pub struct Issued {
    pub id: ShareId,
    pub link: SecretString,
}

impl Vault {
    /// Issue a link to a single item snapshot.
    ///
    /// # Errors
    /// Owner authorization, invalid policy, unsupported item, storage, network or crypto failure.
    pub fn issue_share_link(
        &self,
        item: ItemId,
        lifetime: Duration,
        openings: u32,
        passphrase: Option<&SecretString>,
    ) -> Result<Issued> {
        let lifetime_ms = lifetime_ms(lifetime)?;
        if !(1..=MAX_OPENINGS).contains(&openings)
            || passphrase.is_some_and(|value| value.expose_secret().is_empty())
        {
            return Err(Error::ShareInvalid);
        }
        let server = self.share_server()?;
        let id = ShareId::new_random();
        let seed = SigningKey::generate()?.transport_seed();
        let (key, signing) = share_link_keys(&seed, *id.as_bytes(), passphrase)?;
        let parcel = self.seal_snapshot(&[item], id, &key, None)?;
        self.share_session(&server)?.issue_share(&Issue {
            id,
            lifetime_ms,
            verifier: signing.verifying_key().to_bytes(),
            parcel,
            openings,
            delay_ms: 0,
            escrow_signer: None,
        })?;
        // A private gateway can refuse publication. Only build a recipient URL
        // once the server has accepted the snapshot under this prefix.
        let link = ShareLink::item(&server, self.id(), id, seed, passphrase.is_some())?;
        Ok(Issued {
            id,
            link: link.to_secret(),
        })
    }

    /// Issue a delayed snapshot to an out-of-band verified contact key.
    ///
    /// # Errors
    /// Owner authorization, invalid policy, unsupported item, storage, network or crypto failure.
    pub fn issue_emergency_share(
        &self,
        items: &[ItemId],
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
        let id = ShareId::new_random();
        let key = DataKey::generate()?;
        let wrapped = seal_emergency_key(&contact.public, &key, id.as_bytes())?;
        let parcel = self.seal_snapshot(items, id, &key, Some(wrapped))?;
        let commitment = parcel.emergency_commitment();
        self.share_session(&server)?.issue_share(&Issue {
            id,
            lifetime_ms,
            verifier: contact.public.signing().to_bytes(),
            parcel,
            openings: 0,
            delay_ms,
            escrow_signer: None,
        })?;
        let link = ShareLink::emergency(&server, self.id(), id, commitment)?;
        Ok(Issued {
            id,
            link: link.to_secret(),
        })
    }

    /// List unexpired shares and ready times in the owner vault.
    ///
    /// # Errors
    /// Owner authorization, server attachment or connection failure.
    pub fn snapshot_shares(&self) -> Result<Vec<Summary>> {
        Ok(self.share_session(&self.share_server()?)?.list_shares()?)
    }

    /// Revoke a snapshot share before or after a request.
    ///
    /// # Errors
    /// Owner authorization, server attachment or connection failure, or unknown share id.
    pub fn revoke_snapshot_share(&self, id: ShareId) -> Result<()> {
        self.share_session(&self.share_server()?)?
            .revoke_share(id)
            .map_err(delivery_error)
    }

    /// Start a request or read the ready time of an existing request.
    ///
    /// # Errors
    /// The link is invalid, access is unavailable or the relay cannot be reached.
    pub fn request_emergency_share(&self, link: &ShareLink) -> Result<Summary> {
        if link.seed().is_some() {
            return Err(Error::ShareInvalid);
        }
        link.request(self.keys.user.signing_key())
            .map_err(delivery_error)
    }

    /// Deliver and atomically import an emergency snapshot into this unlocked vault.
    ///
    /// # Errors
    /// The vault is read-only, access is unavailable, the relay cannot be reached or import failed.
    pub fn claim_emergency_share(&mut self, link: &ShareLink) -> Result<usize> {
        self.check_writable()?;
        if link.seed().is_some() {
            return Err(Error::ShareInvalid);
        }
        let parcel = link
            .deliver(self.keys.user.signing_key())
            .map_err(delivery_error)?;
        let wrapped = link.emergency_wrap(&parcel).ok_or(Error::ShareInvalid)?;
        let key = open_emergency_key(&self.keys.user, &wrapped, link.id().as_bytes())?;
        Ok(self
            .import(open_snapshot(
                link.id(),
                &key,
                &parcel.ciphertext,
                link.is_escrow(),
            )?)?
            .added)
    }

    /// Redeem a link and atomically import its single item into this unlocked vault.
    ///
    /// # Errors
    /// The vault is read-only, access is unavailable, the relay cannot be reached or import failed.
    pub fn open_snapshot_share(
        &mut self,
        link: &ShareLink,
        passphrase: Option<&SecretString>,
    ) -> Result<usize> {
        self.check_writable()?;
        let seed = link.seed().ok_or(Error::ShareInvalid)?;
        if link.requires_passphrase() && passphrase.is_none() {
            return Err(Error::SharePassphrase);
        }
        let (key, signing) = share_link_keys(seed, *link.id().as_bytes(), passphrase)?;
        let parcel = link.deliver(&signing).map_err(delivery_error)?;
        let items = open_snapshot(link.id(), &key, &parcel.ciphertext, link.is_escrow())?;
        if items.len() != 1 || parcel.wrapped_key.is_some() {
            return Err(Error::ShareInvalid);
        }
        Ok(self.import(items)?.added)
    }

    fn share_server(&self) -> Result<String> {
        self.require_owner()?;
        self.sync_server()?.ok_or(Error::ShareServerRequired)
    }

    fn share_session(&self, server: &str) -> Result<ServerTransport> {
        let login = Login {
            device_id: self.author.device,
            device_key: &self.keys.device,
            cert: self.own_cert()?,
        };
        Ok(ServerTransport::for_shares(server, self.id())?.log_in(&login)?)
    }

    fn seal_snapshot(
        &self,
        ids: &[ItemId],
        id: ShareId,
        key: &DataKey,
        wrapped_key: Option<Vec<u8>>,
    ) -> Result<Parcel> {
        if ids.is_empty() || ids.len() > MAX_ITEMS {
            return Err(Error::ShareInvalid);
        }
        let mut items = Vec::with_capacity(ids.len());
        for item_id in ids.iter().copied() {
            if items.iter().any(|item: &Item| item.id == item_id) {
                return Err(Error::ShareInvalid);
            }
            let mut item = self.get(item_id)?;
            sanitize(&mut item, false)?;
            items.push(item);
        }
        seal_items(&items, id, key, wrapped_key, MAX_CIPHERTEXT)
    }
}

fn seal_items(
    items: &[Item],
    id: ShareId,
    key: &DataKey,
    wrapped_key: Option<Vec<u8>>,
    maximum: usize,
) -> Result<Parcel> {
    let size = minicbor::len(items);
    if size > maximum - SEAL_OVERHEAD {
        return Err(Error::ShareSize);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size));
    minicbor::encode(items, &mut *bytes).map_err(|_| Error::ShareInvalid)?;
    let ciphertext = seal(key, &bytes, &Aad::shared_snapshot(id.as_bytes()))?;
    Ok(Parcel {
        ciphertext,
        wrapped_key,
    })
}

fn delivery_error(error: rs_pass_sync_client::Error) -> Error {
    match error {
        rs_pass_sync_client::Error::Server { status: 404, .. } => Error::ShareUnavailable,
        other => other.into(),
    }
}

fn lifetime_ms(duration: Duration) -> Result<u64> {
    u64::try_from(duration.as_millis())
        .ok()
        .filter(|ms| (1..=MAX_LIFETIME_MS).contains(ms))
        .ok_or(Error::ShareInvalid)
}

fn open_snapshot(id: ShareId, key: &DataKey, ciphertext: &[u8], escrow: bool) -> Result<Vec<Item>> {
    let maximum = if escrow {
        MAX_ESCROW_CIPHERTEXT
    } else {
        MAX_CIPHERTEXT
    };
    if ciphertext.len() > maximum {
        return Err(Error::ShareSize);
    }
    let bytes = open(key, ciphertext, &Aad::shared_snapshot(id.as_bytes()))?;
    let mut decoder = minicbor::Decoder::new(bytes.expose_secret());
    let maximum = if escrow { MAX_VAULT_ITEMS } else { MAX_ITEMS };
    let count = decoder
        .array()
        .ok()
        .flatten()
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| *n <= maximum && (escrow || *n > 0))
        .ok_or(Error::ShareInvalid)?;
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let mut item = decoder.decode().map_err(|_| Error::ShareInvalid)?;
        sanitize(&mut item, escrow)?;
        items.push(item);
    }
    if bytes.expose_secret().len() != decoder.position() {
        return Err(Error::ShareInvalid);
    }
    Ok(items)
}

fn sanitize(item: &mut Item, escrow: bool) -> Result<()> {
    if item.deleted_at.is_some()
        || matches!(&item.kind, ItemKind::Totp(otp) if rs_pass_otp::is_hotp(&otp.uri).unwrap_or(true))
    {
        return Err(Error::ShareUnsupportedItem);
    }
    if let ItemKind::Login(login) = &mut item.kind {
        if !escrow {
            login.passkeys.clear();
            login.password_history.clear();
        }
        if login
            .totp
            .as_ref()
            .is_some_and(|uri| rs_pass_otp::is_hotp(uri).unwrap_or(true))
        {
            login.totp = None;
        }
    }
    if !escrow {
        item.attachments = Attachments::default();
    }
    item.custom.retain(|field| {
        field.kind != CustomKind::Totp || !rs_pass_otp::is_hotp(&field.value).unwrap_or(true)
    });
    Ok(())
}
