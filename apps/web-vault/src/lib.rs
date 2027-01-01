//! Browser-side proof, verification and decryption. The worker owns all unlocked state.

mod download;
mod machine;
mod share;
mod view;

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rs_pass_crypto::{
    Aad, IndexKey, Purpose, SecretKey, UserKeyset, VaultKey, derive_kek, open_vault_key, unwrap_key,
};
use rs_pass_model::{ItemId, VaultId};
use rs_pass_sync_proto::membership::{Membership, Role, Roster};
use rs_pass_sync_proto::server::web_vault::{Account, Login, message};
use rs_pass_sync_proto::server::{Challenge, Session};
use rs_pass_sync_proto::{Authority, Entry, JoinInfo};
use secrecy::SecretString;
use std::collections::BTreeMap;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub struct WebVault {
    id: VaultId,
    join: JoinInfo,
    roster: Option<Roster>,
    user: [u8; 16],
    account: Option<UserKeyset>,
    keys: Vec<(VaultKey, IndexKey)>,
    download: download::Download,
    items: BTreeMap<ItemId, Entry>,
}

impl core::fmt::Debug for WebVault {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WebVault").finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl WebVault {
    /// Open and authenticate encrypted join metadata with locally entered credentials.
    ///
    /// # Errors
    /// The credentials or encrypted join data could not be authenticated.
    pub fn unlock(
        id: &str,
        password: String,
        secret: String,
        account_bytes: &[u8],
        bytes: &[u8],
    ) -> Result<Self, JsValue> {
        let password = SecretString::from(password);
        let secret = zeroize::Zeroizing::new(secret);
        let failed = || JsValue::from_str("WEB-UNLOCK-CREDENTIALS");
        let invalid = || JsValue::from_str("WEB-DECRYPT-INTEGRITY");
        let id: VaultId = id.parse().map_err(|_| failed())?;
        let join = JoinInfo::from_cbor(bytes).map_err(|_| invalid())?;
        let account_join = JoinInfo::from_cbor(account_bytes).map_err(|_| invalid())?;
        let user = account_join.user_id;
        let user_secret = SecretKey::parse(&secret).map_err(|_| failed())?;
        let kek = derive_kek(
            &password,
            &user_secret,
            &account_join.salt,
            &account_join.kdf,
        )
        .map_err(|_| failed())?;
        let account =
            UserKeyset::unwrap(&kek, &account_join.wrapped_keyset, &user).map_err(|_| failed())?;
        if account.public_key().map_err(|_| invalid())? != account_join.user_public {
            return Err(invalid());
        }
        let roster = authenticate_join(id, &join).map_err(|_| invalid())?;
        let active = match &roster {
            Some(roster) => roster
                .active(&user)
                .is_some_and(|m| m.key.public == account_join.user_public),
            None => user == join.user_id && account_join.user_public == join.user_public,
        };
        if !active {
            return Err(JsValue::from_str("WEB-UNLOCK-ACCESS"));
        }
        let keys = open_keys(id, &join, roster.as_ref(), &user, &account).map_err(|_| invalid())?;
        Ok(Self {
            id,
            join,
            roster,
            user,
            account: Some(account),
            keys,
            download: download::Download::default(),
            items: BTreeMap::new(),
        })
    }

    /// Request a challenge for this account.
    ///
    /// # Errors
    /// The challenge request could not be encoded.
    pub fn challenge_request(&self) -> Result<Vec<u8>, JsError> {
        minicbor::to_vec(Account { user: self.user }).map_err(|_| invalid())
    }

    /// Produce a one-use account proof and discard the account keyset.
    ///
    /// # Errors
    /// Malformed challenge or the proof was already generated.
    pub fn answer(&mut self, bytes: &[u8]) -> Result<Vec<u8>, JsError> {
        let challenge: Challenge = minicbor::decode(bytes).map_err(|_| invalid())?;
        let account = self.account.take().ok_or_else(invalid)?;
        let signature = account.signing_key().sign(
            Purpose::Challenge,
            &message(self.id, &self.user, &challenge.nonce),
        );
        minicbor::to_vec(Login {
            nonce: challenge.nonce,
            signature: signature.to_bytes(),
            user: self.user,
        })
        .map_err(|_| invalid())
    }
}

/// Encode the browser's bearer token for the Authorization header.
///
/// # Errors
/// Malformed session data.
#[wasm_bindgen]
pub fn session_token(bytes: &[u8]) -> Result<JsValue, JsError> {
    let session: Session = minicbor::decode(bytes).map_err(|_| invalid())?;
    let encoded = zeroize::Zeroizing::new(Base64UrlUnpadded::encode_string(&session.token));
    Ok(JsValue::from_str(&encoded))
}

impl WebVault {
    fn authority(&self) -> &dyn Authority {
        self.roster.as_ref().map_or(
            self.join.user_public.signing() as &dyn Authority,
            |roster| roster,
        )
    }
}

fn invalid() -> JsError {
    JsError::new("The server vault could not be verified. Sync a trusted device and try again.")
}

fn authenticate_join(id: VaultId, join: &JoinInfo) -> rs_pass_sync_proto::Result<Option<Roster>> {
    let bad = rs_pass_sync_proto::Error::Signature;
    let Some(roster) = (!join.entries.is_empty())
        .then(|| {
            if join.entries.len() > rs_pass_sync_proto::membership::MAX_ENTRIES {
                return Err(rs_pass_sync_proto::Error::Signature);
            }
            let membership = Membership::from_entries(join.entries.iter().cloned())?;
            let anchor = membership
                .anchor_for(id, &join.user_id, join.user_public.signing())
                .ok_or(rs_pass_sync_proto::Error::Signature)?;
            Ok::<_, rs_pass_sync_proto::Error>(membership.fold(id, &anchor))
        })
        .transpose()?
    else {
        join.verify(join.user_public.signing())?;
        return Ok(None);
    };
    let creator = roster.member(&join.user_id).ok_or(bad)?;
    if creator.key.public != join.user_public {
        return Err(rs_pass_sync_proto::Error::Signature);
    }
    let signer = roster
        .active(&join.signer.unwrap_or(join.user_id))
        .filter(|member| member.role == Role::Owner)
        .ok_or(rs_pass_sync_proto::Error::Signature)?;
    join.verify_signed_by(signer.key.public.signing())?;
    Ok(Some(roster))
}

fn open_keys(
    id: VaultId,
    join: &JoinInfo,
    roster: Option<&Roster>,
    user: &[u8; 16],
    account: &UserKeyset,
) -> rs_pass_crypto::Result<Vec<(VaultKey, IndexKey)>> {
    let v = id.as_bytes();
    let denied = rs_pass_crypto::Error::Format;
    let (wrap, index, retired) = match roster.and_then(|r| r.keys.as_ref()) {
        Some(epoch) if epoch.epoch == join.epoch && roster.is_some_and(|r| !r.epoch_conflict) => (
            epoch.wrap_for(user).ok_or(denied)?,
            epoch.index_key.as_slice(),
            epoch.retired.as_slice(),
        ),
        None if user == &join.user_id => (
            join.wrapped_vault_key.as_slice(),
            join.wrapped_index_key.as_slice(),
            join.retired.as_slice(),
        ),
        _ => return Err(denied),
    };
    let vault = open_vault_key(account, wrap, v, user)?;
    let index = unwrap_key(&vault, index, &Aad::index_key(v))?;
    let retired = retired
        .iter()
        .map(|retired| {
            Ok((
                unwrap_key(
                    &vault,
                    &retired.wrapped_vault_key,
                    &Aad::retired_vault_key(v, retired.epoch),
                )?,
                unwrap_key(
                    &vault,
                    &retired.wrapped_index_key,
                    &Aad::retired_index_key(v, retired.epoch),
                )?,
            ))
        })
        .collect::<rs_pass_crypto::Result<Vec<_>>>()?;
    Ok(std::iter::once((vault, index)).chain(retired).collect())
}
