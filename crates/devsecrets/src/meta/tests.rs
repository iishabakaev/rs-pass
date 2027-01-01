use rs_pass_crypto::{
    Aad, DataKey, SymmetricKey, UserKeyset, VaultKey, seal, unwrap_key, wrap_key,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::{KeyRing, Recipients, decrypt, encrypt};

struct Ring {
    vault: VaultId,
    key: VaultKey,
}

impl KeyRing for Ring {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.vault)
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        Ok((
            self.vault,
            1,
            wrap_key(
                &self.key,
                key,
                &Aad::data_key_vault(self.vault.as_bytes(), file_id),
            )?,
        ))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        _: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        Ok(unwrap_key(
            &self.key,
            blob,
            &Aad::data_key_vault(vault.as_bytes(), file_id),
        )?)
    }

    fn user(&self) -> Option<UserPublicKey> {
        None
    }

    fn open_for_user(&self, _: &[u8], _: &[u8; 16]) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn resolve(&self, _: &str) -> Result<Zeroizing<String>> {
        Err(Error::NoRecipient)
    }
}

fn with_meta(bytes: &[u8], meta: &Meta) -> Result<Vec<u8>> {
    let mut doc = crate::document::parse(Format::Json, bytes)?;
    doc.set_meta(Some(meta.to_text()));
    doc.to_bytes()
}

#[test]
fn hidden_user_on_vault_recipient_cannot_disappear_from_a_recipient_check() -> Result<()> {
    let ring = Ring {
        vault: VaultId::new_random(),
        key: VaultKey::generate()?,
    };
    let plain = br#"{"secret":"private"}"#;
    let encrypted = encrypt(
        plain,
        Format::Json,
        &Recipients {
            vault: true,
            users: Vec::new(),
        },
        &ring,
    )?;
    let doc = crate::document::parse(Format::Json, &encrypted)?;
    let mut meta = Meta::from_text(Format::Json, &doc.meta().expect("metadata"))?;
    let recipient = &meta.recipients[0];
    let key = ring.unwrap_from_vault(ring.vault, 1, &recipient.wrapped, &meta.file_id)?;
    let mut pairs: Vec<_> = doc
        .leaves()
        .into_iter()
        .map(|(path, scalar)| {
            let crate::leaf::Scalar::Str(text) = scalar else {
                panic!("encrypted leaf")
            };
            (crate::path::path_cbor(&path), path, text)
        })
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let leaves: Vec<_> = pairs.iter().map(|(_, path, text)| (path, text)).collect();
    meta.version = 1;
    meta.mac = seal(
        &key,
        &Sha256::digest(minicbor::to_vec(&leaves).expect("leaf CBOR")),
        &Aad::dev_digest(&meta.file_id),
    )?;
    let encrypted = with_meta(&encrypted, &meta)?;
    let foreign = UserKeyset::generate()?.public_key()?;
    meta.recipients.first_mut().expect("vault recipient").user = Some(user_bytes(&foreign));
    let forged = with_meta(&encrypted, &meta)?;

    // The v1 digest authenticates leaves, not the recipient roster.
    let opened = decrypt(&forged, Format::Json, &ring, false)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&opened).expect("json"),
        serde_json::from_slice::<serde_json::Value>(plain).expect("json")
    );
    assert!(matches!(
        recipients(&forged, Format::Json),
        Err(Error::Parse { .. })
    ));
    meta.recipients.first_mut().expect("vault recipient").user = None;
    meta.recipients.push(Recipient {
        kind: USER,
        vault: None,
        epoch: None,
        user: Some(user_bytes(&foreign)),
        wrapped: vec![0],
    });
    let appended = with_meta(&encrypted, &meta)?;
    assert_eq!(
        decrypt(&appended, Format::Json, &ring, false)?.as_slice(),
        opened.as_slice()
    );
    assert_eq!(recipients(&appended, Format::Json)?.len(), 2);
    Ok(())
}

#[test]
fn malformed_recipients_are_refused_instead_of_being_omitted() -> Result<()> {
    let vault = VaultId::new_random();
    let foreign = UserKeyset::generate()?.public_key()?;
    let valid_vault = Recipient {
        kind: VAULT,
        vault: Some(vault),
        epoch: None,
        user: None,
        wrapped: Vec::new(),
    };
    let valid_user = Recipient {
        kind: USER,
        vault: None,
        epoch: None,
        user: Some(user_bytes(&foreign)),
        wrapped: vec![0],
    };
    let meta = Meta {
        version: 1,
        file_id: [0; 16],
        recipients: vec![valid_vault.clone()],
        mac: Vec::new(),
    };
    let legacy = with_meta(b"{}", &meta)?;
    assert_eq!(
        recipients(&legacy, Format::Json)?,
        [RecipientInfo::Vault { vault, epoch: 1 }]
    );
    let malformed = [
        Recipient {
            vault: None,
            ..valid_vault.clone()
        },
        Recipient {
            user: Some(user_bytes(&foreign)),
            ..valid_vault.clone()
        },
        Recipient {
            kind: 2,
            ..valid_vault.clone()
        },
        Recipient {
            user: None,
            ..valid_user.clone()
        },
        Recipient {
            user: Some(vec![0; 32]),
            ..valid_user.clone()
        },
        Recipient {
            vault: Some(vault),
            ..valid_user.clone()
        },
        Recipient {
            epoch: Some(1),
            ..valid_user.clone()
        },
    ];
    for bad in malformed {
        let changed = Meta {
            recipients: vec![valid_vault.clone(), bad],
            ..meta.clone()
        };
        assert!(matches!(
            recipients(&with_meta(b"{}", &changed)?, Format::Json),
            Err(Error::Parse { .. })
        ));
    }
    Ok(())
}

#[test]
fn v2_unknown_duplicate_and_trailing_cbor_are_refused_before_roster_use() -> Result<()> {
    let ring = Ring {
        vault: VaultId::new_random(),
        key: VaultKey::generate()?,
    };
    let encrypted = encrypt(
        br#"{"secret":"private"}"#,
        Format::Json,
        &Recipients {
            vault: true,
            users: Vec::new(),
        },
        &ring,
    )?;
    let doc = crate::document::parse(Format::Json, &encrypted)?;
    let meta = Meta::from_text(Format::Json, &doc.meta().expect("metadata"))?;
    assert_eq!(meta.version, 2);
    let canonical = minicbor::to_vec(&meta).expect("metadata CBOR");
    assert_eq!(canonical[0], 0xa4);
    let mut unknown = canonical.clone();
    unknown[0] = 0xa5;
    unknown.extend_from_slice(&[0x18, 99, 0xf6]);
    let mut duplicate = canonical.clone();
    duplicate[0] = 0xa5;
    duplicate.extend_from_slice(&[0, 2]);
    let mut trailing = canonical.clone();
    trailing.push(0xf6);
    let mut alternate = canonical;
    assert_eq!(&alternate[1..3], &[0, 2]);
    alternate.splice(2..3, [0x18, 2]);
    for encoded in [unknown, duplicate, trailing, alternate] {
        assert!(matches!(
            Meta::from_text(Format::Json, &Base64UrlUnpadded::encode_string(&encoded)),
            Err(Error::Parse { .. })
        ));
    }
    Ok(())
}
