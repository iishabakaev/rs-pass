//! `WebAuthn` credential stored in a login (`docs/product/item-types.md`).

use minicbor::{CborLen, Decode, Encode};

use crate::{SecretBytes, Timestamp};

#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct Passkey {
    #[n(0)]
    pub rp_id: String,
    #[cbor(n(1), with = "minicbor::bytes")]
    pub user_handle: Vec<u8>,
    #[n(2)]
    pub user_name: String,
    #[n(3)]
    pub user_display_name: Option<String>,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub credential_id: Vec<u8>,
    /// P-256 or Ed25519 private key, PKCS#8 DER.
    #[n(5)]
    pub private_key: SecretBytes,
    #[n(6)]
    pub sign_count: u32,
    #[n(7)]
    pub created: Timestamp,
    #[n(8)]
    pub discoverable: bool,
}

/// Passkey fields readable while locked (index tier).
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct PasskeyIndex {
    #[n(0)]
    pub rp_id: String,
    #[n(1)]
    pub user_name: String,
    #[n(2)]
    pub user_display_name: Option<String>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub credential_id: Vec<u8>,
}

impl From<&Passkey> for PasskeyIndex {
    fn from(p: &Passkey) -> Self {
        Self {
            rp_id: p.rp_id.clone(),
            user_name: p.user_name.clone(),
            user_display_name: p.user_display_name.clone(),
            credential_id: p.credential_id.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{
        Error, IndexTier, Item, ItemId, ItemKind, Login, Result, SecretTier, UrlMatch, VaultId,
    };

    fn passkey(key: Vec<u8>, sign_count: u32) -> Passkey {
        Passkey {
            rp_id: "example.com".into(),
            user_handle: vec![1, 2, 3],
            user_name: "alice@example.com".into(),
            user_display_name: Some("Alice".into()),
            credential_id: vec![9; 16],
            private_key: SecretBytes::from(key),
            sign_count,
            created: Timestamp(7),
            discoverable: true,
        }
    }

    fn item(passkeys: Vec<Passkey>) -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::new_random(),
            title: "example.com".into(),
            tags: Vec::new(),
            favorite: false,
            notes: None,
            custom: Vec::new(),
            created: Timestamp(1),
            modified: Timestamp(1),
            deleted_at: None,
            attachments: crate::Attachments::default(),
            kind: ItemKind::Login(Login {
                passkeys,
                ..Login::default()
            }),
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    fn decode_err(e: &minicbor::decode::Error) -> Error {
        Error::Decode {
            what: "test",
            reason: e.to_string(),
        }
    }

    #[test]
    fn login_written_before_passkeys_decodes() -> Result<()> {
        #[derive(Encode)]
        #[cbor(map)]
        struct Legacy {
            #[n(0)]
            urls: Vec<UrlMatch>,
            #[n(1)]
            username: Option<String>,
            #[n(4)]
            password_history: Vec<u8>,
        }
        let bytes = minicbor::to_vec(Legacy {
            urls: Vec::new(),
            username: Some("alice".into()),
            password_history: Vec::new(),
        })
        .map_err(|_| Error::Encode { what: "legacy" })?;
        let login: Login = minicbor::decode(&bytes).map_err(|e| decode_err(&e))?;
        assert!(login.passkeys.is_empty());
        assert_eq!(login.username.as_deref(), Some("alice"));
        Ok(())
    }

    #[test]
    fn index_tier_lists_passkeys_without_private_key() -> Result<()> {
        let key = b"pkcs8-private-key-bytes".to_vec();
        let (index, secret) = item(vec![passkey(key.clone(), 3)]).split();
        assert_eq!(
            index.passkeys,
            [PasskeyIndex {
                rp_id: "example.com".into(),
                user_name: "alice@example.com".into(),
                user_display_name: Some("Alice".into()),
                credential_id: vec![9; 16],
            }]
        );
        let index_bytes = index.to_cbor()?;
        assert!(!contains(&index_bytes, &key));
        assert_eq!(IndexTier::from_cbor(&index_bytes)?, index);

        let back = SecretTier::from_cbor(&secret.to_cbor()?, &index)?.into_item();
        let ItemKind::Login(login) = back.kind else {
            return Err(Error::TierMismatch);
        };
        let [stored] = login.passkeys.as_slice() else {
            return Err(Error::TierMismatch);
        };
        assert_eq!(stored.private_key.expose(), key);
        assert_eq!(stored.sign_count, 3);
        assert_eq!(format!("{:?}", stored.private_key), "[REDACTED]");
        Ok(())
    }

    proptest! {
        #[test]
        fn passkey_cbor_round_trips(
            key in prop::collection::vec(any::<u8>(), 0..80),
            handle in prop::collection::vec(any::<u8>(), 0..64),
            name in ".*",
            sign_count: u32,
            discoverable: bool,
        ) {
            let mut p = passkey(key, sign_count);
            p.user_handle = handle;
            p.user_name = name;
            p.discoverable = discoverable;
            let bytes = minicbor::to_vec(&p).map_err(|_| Error::Encode { what: "passkey" })?;
            let back: Passkey = minicbor::decode(&bytes).map_err(|e| decode_err(&e))?;
            prop_assert_eq!(minicbor::to_vec(&back).map_err(|_| Error::Encode { what: "passkey" })?, bytes);
            prop_assert_eq!(back.private_key.expose(), p.private_key.expose());
        }
    }
}
