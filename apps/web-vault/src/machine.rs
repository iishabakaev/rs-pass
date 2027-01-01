use std::collections::BTreeMap;

use rs_pass_crypto::{Purpose, SigningKey, UserKeyset};
use rs_pass_model::{ItemId, VaultId, stored_scalar};
use rs_pass_sync_proto::server::{Challenge, ChallengeRequest, SessionRequest, login_message};
use rs_pass_sync_proto::service::TokenWire;
use rs_pass_sync_proto::{Entry, JoinInfo};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{WebVault, authenticate_join, open_keys};

#[wasm_bindgen]
pub struct MachineAccount {
    token: TokenWire,
    keys: UserKeyset,
    device: SigningKey,
}

impl core::fmt::Debug for MachineAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MachineAccount").finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl MachineAccount {
    /// Parse an owner-issued service account token.
    ///
    /// # Errors
    /// The token is malformed or inconsistent.
    #[wasm_bindgen(constructor)]
    pub fn new(text: String) -> Result<Self, JsError> {
        let text = Zeroizing::new(text);
        if text.len() > 1024 * 1024 {
            return Err(invalid());
        }
        let (mut token, keys, device) = TokenWire::parse(&text).map_err(|_| invalid())?;
        token.seeds.zeroize();
        token.device_seed.zeroize();
        Ok(Self {
            token,
            keys,
            device,
        })
    }

    #[must_use]
    pub fn endpoint(&self) -> String {
        self.token.server.clone()
    }

    /// # Errors
    /// Vault identifiers could not be encoded.
    pub fn vault_ids(&self) -> Result<String, JsError> {
        let ids = self
            .token
            .vaults
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        serde_json::to_string(&ids).map_err(|_| invalid())
    }

    /// Verify the owner-pinned membership and open its locally wrapped read keys.
    ///
    /// # Errors
    /// Invalid join data or no current authorization for this vault.
    pub fn open(&self, id: &str, bytes: &[u8]) -> Result<WebVault, JsError> {
        let id = self.vault_id(id)?;
        let join = JoinInfo::from_cbor(bytes).map_err(|_| invalid())?;
        let roster = authenticate_join(id, &join)
            .map_err(|_| invalid())?
            .ok_or_else(invalid)?;
        let pinned = self.token.anchors.iter().find(|anchor| anchor.vault == id);
        if pinned.is_none_or(|pin| roster.anchor.is_none_or(|key| key.to_bytes() != pin.key)) {
            return Err(invalid());
        }
        let user = self.token.user_id;
        let public = self.keys.public_key().map_err(|_| invalid())?;
        if roster
            .active(&user)
            .is_none_or(|member| member.key.public != public)
        {
            return Err(invalid());
        }
        let keys = open_keys(id, &join, Some(&roster), &user, &self.keys).map_err(|_| invalid())?;
        Ok(WebVault {
            id,
            join,
            roster: Some(roster),
            user,
            account: None,
            keys,
            download: crate::download::Download::default(),
            items: BTreeMap::new(),
        })
    }

    /// # Errors
    /// The challenge request could not be encoded.
    pub fn challenge(&self) -> Result<Vec<u8>, JsError> {
        minicbor::to_vec(ChallengeRequest {
            device_id: self.token.device_id,
        })
        .map_err(|_| invalid())
    }

    /// # Errors
    /// Invalid vault reference or challenge.
    pub fn proof(&self, id: &str, bytes: &[u8]) -> Result<Vec<u8>, JsError> {
        let vault = self.vault_id(id)?;
        let challenge: Challenge = minicbor::decode(bytes).map_err(|_| invalid())?;
        let device_id = self.token.device_id;
        let message = login_message(vault, device_id, &challenge.nonce);
        minicbor::to_vec(SessionRequest {
            device_id,
            nonce: challenge.nonce,
            signature: self.device.sign(Purpose::Challenge, &message).to_bytes(),
            cert: Some(self.token.cert.clone()),
        })
        .map_err(|_| invalid())
    }
}

impl MachineAccount {
    fn vault_id(&self, text: &str) -> Result<VaultId, JsError> {
        let id = text.parse().map_err(|_| invalid())?;
        self.token
            .vaults
            .contains(&id)
            .then_some(id)
            .ok_or_else(invalid)
    }
}

#[wasm_bindgen]
impl WebVault {
    /// Return an exact stored field only after every captured log has verified.
    ///
    /// # Errors
    /// The snapshot is incomplete.
    pub fn machine_scalar(&self, item: &str, field: &str) -> Result<JsValue, JsError> {
        if !self.download.complete() {
            return Err(invalid());
        }
        let active = self.items.values().filter_map(|entry| match entry {
            Entry::Live(state) if state.item.deleted_at.is_none() => Some(&state.item),
            _ => None,
        });
        let id = item.parse::<ItemId>();
        let mut matches = active.filter(|value| match id {
            Ok(id) => value.id == id,
            Err(_) => value.title == item,
        });
        let value = matches.next();
        if matches.next().is_some() {
            return Ok(JsValue::UNDEFINED);
        }
        Ok(value
            .and_then(|value| stored_scalar(value, field))
            .filter(|value| value.len() <= 16 * 1024 * 1024)
            .map_or(JsValue::UNDEFINED, JsValue::from_str))
    }
}

fn invalid() -> JsError {
    JsError::new("direct relay read failed")
}
