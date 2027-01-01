//! Index / secret tier split, `docs/product/item-types.md` § Field tiers.

use minicbor::{CborLen, Decode, Encode};
use zeroize::Zeroizing;

use crate::{Error, Item, ItemId, ItemKind, ItemType, PasskeyIndex, Result, Timestamp, UrlMatch};

/// Fields readable while locked (for suggestions). Never holds secrets.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode, CborLen)]
#[cbor(map)]
pub struct IndexTier {
    #[n(0)]
    pub id: ItemId,
    #[n(1)]
    pub item_type: ItemType,
    #[n(2)]
    pub title: String,
    #[n(3)]
    pub favorite: bool,
    #[n(4)]
    pub tags: Vec<String>,
    #[n(5)]
    pub urls: Vec<UrlMatch>,
    #[n(6)]
    pub username: Option<String>,
    #[n(7)]
    pub card_brand: Option<String>,
    #[n(8)]
    pub card_last4: Option<String>,
    #[n(9)]
    pub ssh_public_key: Option<String>,
    #[n(10)]
    pub ssh_fingerprint: Option<String>,
    #[n(11)]
    pub ssh_hosts: Vec<String>,
    #[n(12)]
    pub age_recipient: Option<String>,
    #[n(13)]
    pub openbao_address: Option<String>,
    #[n(14)]
    pub openbao_namespace: Option<String>,
    #[n(15)]
    pub deleted_at: Option<Timestamp>,
    /// Login passkeys without their keys.
    #[cbor(default)]
    #[n(16)]
    pub passkeys: Vec<PasskeyIndex>,
}

/// Full item, encrypted under the item key. Superset of the index tier.
#[derive(Debug, Clone, Encode, Decode, CborLen)]
#[cbor(transparent)]
pub struct SecretTier(#[n(0)] Item);

impl IndexTier {
    fn of(item: &Item) -> Self {
        let mut tier = Self {
            id: item.id,
            item_type: item.kind.item_type(),
            title: item.title.clone(),
            favorite: item.favorite,
            tags: item.tags.clone(),
            urls: Vec::new(),
            username: None,
            card_brand: None,
            card_last4: None,
            ssh_public_key: None,
            ssh_fingerprint: None,
            ssh_hosts: Vec::new(),
            age_recipient: None,
            openbao_address: None,
            openbao_namespace: None,
            deleted_at: item.deleted_at,
            passkeys: Vec::new(),
        };
        match &item.kind {
            ItemKind::Login(l) => {
                tier.urls.clone_from(&l.urls);
                tier.username.clone_from(&l.username);
                tier.passkeys = l.passkeys.iter().map(PasskeyIndex::from).collect();
            }
            ItemKind::Card(c) => {
                tier.card_brand.clone_from(&c.brand);
                tier.card_last4 = c.last4();
            }
            ItemKind::SshKey(k) => {
                tier.ssh_public_key = Some(k.public_key.clone());
                tier.ssh_fingerprint = Some(k.fingerprint.clone());
                tier.ssh_hosts.clone_from(&k.hosts);
            }
            ItemKind::AgeKey(k) => tier.age_recipient = Some(k.recipient.clone()),
            ItemKind::OpenbaoCredential(o) => {
                tier.openbao_address = Some(o.address.clone());
                tier.openbao_namespace.clone_from(&o.namespace);
            }
            ItemKind::BankAccount(_)
            | ItemKind::SoftwareLicense(_)
            | ItemKind::CryptoWallet(_)
            | ItemKind::Wifi(_)
            | ItemKind::IdDocument(_)
            | ItemKind::ApiCredential(_)
            | ItemKind::Note(_)
            | ItemKind::Identity(_)
            | ItemKind::Totp(_) => {}
        }
        tier
    }

    /// # Errors
    /// [`Error::Encode`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Vec<u8>> {
        encode(self, "index tier").map(|b| b.to_vec())
    }

    /// # Errors
    /// [`Error::Decode`] on malformed input.
    pub fn from_cbor(bytes: &[u8]) -> Result<Self> {
        minicbor::decode(bytes).map_err(|e| decode_error("index tier", &e))
    }
}

impl SecretTier {
    #[must_use]
    pub fn item(&self) -> &Item {
        &self.0
    }

    #[must_use]
    pub fn into_item(self) -> Item {
        self.0
    }

    /// Encoded into a buffer sized up front, so no partial copies are left behind.
    ///
    /// # Errors
    /// [`Error::Encode`] only on an encoder bug.
    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        encode(self, "secret tier")
    }

    /// # Errors
    /// [`Error::Decode`] on malformed input; [`Error::TierMismatch`] if `index` is another item's.
    pub fn from_cbor(bytes: &[u8], index: &IndexTier) -> Result<Self> {
        let tier: Self = minicbor::decode(bytes).map_err(|e| decode_error("secret tier", &e))?;
        if tier.0.id != index.id {
            return Err(Error::TierMismatch);
        }
        Ok(tier)
    }
}

impl Item {
    /// Split into the two ciphertext payloads of a record.
    #[must_use]
    pub fn split(&self) -> (IndexTier, SecretTier) {
        (IndexTier::of(self), SecretTier(self.clone()))
    }

    /// Index tier of [`Self::split`], without copying the secret fields.
    #[must_use]
    pub fn index_tier(&self) -> IndexTier {
        IndexTier::of(self)
    }

    /// [`SecretTier::to_cbor`] of [`Self::split`] (same bytes: the tier is the item), without
    /// copying the item.
    ///
    /// # Errors
    /// [`Error::Encode`] only on an encoder bug.
    pub fn secret_tier_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        encode(self, "secret tier")
    }
}

pub(crate) fn encode<T: Encode<()> + CborLen<()>>(
    value: &T,
    what: &'static str,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(minicbor::len(value)));
    minicbor::encode(value, &mut *out).map_err(|_| Error::Encode { what })?;
    Ok(out)
}

fn decode_error(what: &'static str, e: &minicbor::decode::Error) -> Error {
    Error::Decode {
        what,
        reason: e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Card, Login, SecretText, UrlRule, VaultId};

    fn login() -> Item {
        Item {
            id: ItemId::new_random(),
            vault_id: VaultId::new_random(),
            title: "Mail".into(),
            tags: vec!["work".into()],
            favorite: true,
            notes: Some(SecretText::from("note-secret".to_owned())),
            custom: Vec::new(),
            created: Timestamp(1),
            modified: Timestamp(2),
            deleted_at: None,
            attachments: crate::Attachments::default(),
            kind: ItemKind::Login(Login {
                urls: vec![UrlMatch {
                    url: "https://mail.example".into(),
                    rule: UrlRule::Domain,
                }],
                username: Some("alice".into()),
                password: Some(SecretText::from("hunter2".to_owned())),
                ..Login::default()
            }),
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    proptest::proptest! {
        #[test]
        fn index_tier_cbor_round_trips(
            title in ".*",
            tags in proptest::collection::vec(".*", 0..4),
            username in proptest::option::of(".*"),
            favorite: bool,
            deleted in proptest::option::of(proptest::num::i64::ANY),
        ) {
            let mut item = login();
            item.title = title;
            item.tags = tags;
            item.favorite = favorite;
            item.deleted_at = deleted.map(Timestamp);
            if let ItemKind::Login(l) = &mut item.kind {
                l.username = username;
            }
            let (index, _) = item.split();
            proptest::prop_assert_eq!(IndexTier::from_cbor(&index.to_cbor()?)?, index);
        }
    }

    #[test]
    fn borrowed_tiers_equal_split() -> Result<()> {
        let item = login();
        let (index, secret) = item.split();
        assert_eq!(item.index_tier(), index);
        assert_eq!(*item.secret_tier_cbor()?, *secret.to_cbor()?);
        Ok(())
    }

    #[test]
    fn index_tier_carries_no_secrets() -> Result<()> {
        let (index, _) = login().split();
        let bytes = index.to_cbor()?;
        assert!(contains(&bytes, b"alice"));
        assert!(!contains(&bytes, b"hunter2"));
        assert!(!contains(&bytes, b"note-secret"));
        Ok(())
    }

    #[test]
    fn secret_tier_round_trips() -> Result<()> {
        let (index, secret) = login().split();
        let bytes = secret.to_cbor()?;
        let back = SecretTier::from_cbor(&bytes, &index)?;
        assert_eq!(back.to_cbor()?.as_slice(), bytes.as_slice());
        Ok(())
    }

    #[test]
    fn secret_tier_of_other_item_is_rejected() -> Result<()> {
        let (_, secret) = login().split();
        let (other_index, _) = login().split();
        let bytes = secret.to_cbor()?;
        assert!(matches!(
            SecretTier::from_cbor(&bytes, &other_index),
            Err(Error::TierMismatch)
        ));
        Ok(())
    }

    #[test]
    fn card_index_shows_brand_and_last4_only() -> Result<()> {
        let mut item = login();
        item.kind = ItemKind::Card(Card {
            brand: Some("visa".into()),
            number: Some(SecretText::from("4111 1111 1111 1234".to_owned())),
            ..Card::default()
        });
        let (index, _) = item.split();
        assert_eq!(index.card_last4.as_deref(), Some("1234"));
        assert!(!contains(&index.to_cbor()?, b"4111"));
        Ok(())
    }

    #[test]
    fn unknown_map_keys_are_skipped() -> Result<()> {
        let (index, _) = login().split();
        let mut bytes = index.to_cbor()?;
        // Bump the small-map header and append key 99 => "future".
        let head = bytes.first_mut().filter(|b| (0xa0..0xb7).contains(*b));
        *head.ok_or(Error::Encode {
            what: "test map header",
        })? += 1;
        bytes.extend_from_slice(&[0x18, 99, 0x66]);
        bytes.extend_from_slice(b"future");
        assert_eq!(IndexTier::from_cbor(&bytes)?, index);
        Ok(())
    }
}
