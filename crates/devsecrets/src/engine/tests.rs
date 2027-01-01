use rs_pass_crypto::UserKeyset;

use super::*;

#[derive(Debug)]
struct UserRing(UserKeyset);

impl KeyRing for UserRing {
    fn vault_id(&self) -> Option<rs_pass_model::VaultId> {
        None
    }

    fn wrap_for_vault(
        &self,
        _: &DataKey,
        _: &[u8; 16],
    ) -> Result<(rs_pass_model::VaultId, u32, Vec<u8>)> {
        Err(Error::NoRecipient)
    }

    fn unwrap_from_vault(
        &self,
        _: rs_pass_model::VaultId,
        _: u32,
        _: &[u8],
        _: &[u8; 16],
    ) -> Result<DataKey> {
        Err(Error::NoRecipient)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.0.public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(rs_pass_crypto::open_data_key(&self.0, blob, file_id)?)
    }

    fn resolve(&self, _: &str) -> Result<Zeroizing<String>> {
        Err(Error::NoRecipient)
    }
}

#[test]
fn explicit_rotation_keeps_identity_but_old_data_key_and_unapproved_users_lose_new_values()
-> Result<()> {
    let owner = UserRing(UserKeyset::generate()?);
    let approved = UserRing(UserKeyset::generate()?);
    let unapproved = UserRing(UserKeyset::generate()?);
    let source = encrypt(
        br#"{"secret":"private","ref":"rs-pass://-/missing/password"}"#,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![owner.0.public_key()?, unapproved.0.public_key()?],
        },
        &owner,
    )?;
    let old = open_file(&source, Format::Json, &owner)?;
    let rotated = rotate_for_recipients(
        &source,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![approved.0.public_key()?],
        },
        &owner,
    )?;
    let new = open_file(&rotated, Format::Json, &approved)?;
    assert_eq!(new.meta.file_id, old.meta.file_id);
    assert_eq!(new.meta.recipients.len(), 1);
    assert_eq!(
        new.meta.recipients[0].user,
        Some(user_bytes(&approved.0.public_key()?))
    );
    let (path, token, _) = new
        .values
        .iter()
        .find(|(_, _, plain)| plain.is_some())
        .expect("encrypted value");
    assert!(open_value(&old.key, &new.meta.file_id, path, token).is_err());
    for ring in [&owner, &unapproved] {
        assert!(matches!(
            decrypt(&rotated, Format::Json, ring, false),
            Err(Error::NoRecipient)
        ));
        assert!(decrypt(&source, Format::Json, ring, false).is_ok());
    }
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&decrypt(
            &rotated,
            Format::Json,
            &approved,
            false,
        )?)
        .expect("json"),
        serde_json::json!({"secret":"private", "ref":"rs-pass://-/missing/password"})
    );
    Ok(())
}

#[test]
fn explicit_edit_uses_only_supplied_keys_but_retains_old_key_and_unchanged_ciphertext() -> Result<()>
{
    let owner = UserRing(UserKeyset::generate()?);
    let approved = UserRing(UserKeyset::generate()?);
    let old_recipient = UserRing(UserKeyset::generate()?);
    let source = encrypt(
        br#"{"change":"before","keep":"private","ref":"rs-pass://-/missing/password"}"#,
        Format::Json,
        &Recipients {
            vault: false,
            users: vec![owner.0.public_key()?, old_recipient.0.public_key()?],
        },
        &owner,
    )?;
    let old = open_file(&source, Format::Json, &old_recipient)?;
    let roster = Recipients {
        vault: false,
        users: vec![approved.0.public_key()?],
    };
    let edited = reencrypt_for_recipients(
        &source,
        br#"{"change":"after","keep":"private","ref":"rs-pass://-/missing/password"}"#,
        Format::Json,
        &roster,
        &owner,
    )?;
    let new = open_file(&edited, Format::Json, &approved)?;
    assert_eq!(new.meta.file_id, old.meta.file_id);
    assert_eq!(new.meta.recipients.len(), 1);
    assert_eq!(
        new.meta.recipients[0].user,
        Some(user_bytes(&approved.0.public_key()?))
    );
    let before: serde_json::Value = serde_json::from_slice(&source).expect("source json");
    let after: serde_json::Value = serde_json::from_slice(&edited).expect("edited json");
    assert_eq!(before["keep"], after["keep"]);
    assert_eq!(before["ref"], after["ref"]);
    assert_ne!(before["change"], after["change"]);
    assert_eq!(
        open_value(
            &old.key,
            &new.meta.file_id,
            &[Segment::Key("change".to_owned())],
            after["change"].as_str().expect("changed token"),
        )?,
        Scalar::Str("after".to_owned())
    );
    assert!(matches!(
        open_file(&edited, Format::Json, &old_recipient),
        Err(Error::NoRecipient)
    ));
    let plain = decrypt(&edited, Format::Json, &approved, false)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&plain).expect("plaintext json"),
        serde_json::json!({"change":"after", "keep":"private", "ref":"rs-pass://-/missing/password"})
    );
    let mut tampered = before;
    tampered["ref"] = serde_json::json!("rs-pass://-/other/password");
    assert!(matches!(
        reencrypt_for_recipients(
            &serde_json::to_vec(&tampered).expect("tampered json"),
            &plain,
            Format::Json,
            &roster,
            &owner,
        ),
        Err(Error::Integrity)
    ));
    Ok(())
}
