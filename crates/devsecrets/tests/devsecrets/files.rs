//! Behaviour per format against an in-memory key ring.

mod diagnostics;
mod ini;

use rs_pass_crypto::{
    Aad, DataKey, SymmetricKey, UserKeyset, UserPublicKey, VaultKey, open_data_key, unwrap_key,
    wrap_key,
};
use rs_pass_devsecrets::{
    Error, Format, KeyRing, Recipients, Result, decrypt, encrypt, env_values,
    env_values_with_resolution, reencrypt, rotate, update_keys,
};
use rs_pass_model::VaultId;
use zeroize::Zeroizing;

/// One vault (epochs 1..=n) and one user keyset.
#[derive(Debug)]
struct Ring {
    vault: VaultId,
    keys: Vec<VaultKey>,
    user: UserKeyset,
}

impl Ring {
    fn new() -> Result<Self> {
        Ok(Self {
            vault: VaultId::new_random(),
            keys: vec![VaultKey::generate()?],
            user: UserKeyset::generate()?,
        })
    }

    fn other_vault() -> Result<Self> {
        Self::new()
    }
}

impl KeyRing for Ring {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.vault)
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        let epoch = u32::try_from(self.keys.len()).unwrap_or(u32::MAX);
        let current = self.keys.last().ok_or(Error::NoRecipient)?;
        Ok((
            self.vault,
            epoch,
            wrap_key(
                current,
                key,
                &Aad::data_key_vault(self.vault.as_bytes(), file_id),
            )?,
        ))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        let key = usize::try_from(epoch)
            .ok()
            .and_then(|e| self.keys.get(e.checked_sub(1)?))
            .ok_or(Error::NoRecipient)?;
        Ok(unwrap_key(
            key,
            blob,
            &Aad::data_key_vault(vault.as_bytes(), file_id),
        )?)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.user.public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(open_data_key(&self.user, blob, file_id)?)
    }

    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        let value = match reference {
            "rs-pass://v/db/password" => "from-vault",
            "rs-pass://v/db/multiline" => "first\nsecond",
            "rs-pass://v/db/padded" => " leading-space",
            "rs-pass://v/db/continuation" => "trailing-backslash\\",
            _ => return Err(Error::Reference(reference.to_owned())),
        };
        Ok(Zeroizing::new(value.to_owned()))
    }
}

fn vault_only() -> Recipients {
    Recipients {
        vault: true,
        users: Vec::new(),
    }
}

const JSON: &str = r#"{
  "db": {
    "host": "db.internal",
    "password": "s3cret",
    "port": 5432,
    "tls": true,
    "replicas": ["a", "b"]
  },
  "token": "rs-pass://v/db/password",
  "nothing": null
}
"#;

const ENV: &str = "# app\nAPI_KEY=abc123\nexport DB_URL=\"postgres://u:p@h/db\"\nEMPTY=\n";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn json_round_trips_with_types_and_keeps_keys_readable() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(JSON.as_bytes(), Format::Json, &vault_only(), &ring)?;
    let shown = text(&enc);
    assert!(shown.contains("\"host\": \"ENC[rsp1,"));
    assert!(!shown.contains("s3cret") && !shown.contains("5432"));
    assert!(
        shown.contains("rs-pass://v/db/password"),
        "references stay plaintext"
    );
    let back = decrypt(&enc, Format::Json, &ring, false)?;
    let a: serde_json::Value = serde_json::from_str(JSON).map_err(|_| Error::Integrity)?;
    let b: serde_json::Value = serde_json::from_slice(&back).map_err(|_| Error::Integrity)?;
    assert_eq!(a, b);
    let resolved = decrypt(&enc, Format::Json, &ring, true)?;
    assert!(text(&resolved).contains("from-vault"));
    Ok(())
}

#[test]
fn env_round_trips_and_feeds_exec_env() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(ENV.as_bytes(), Format::Env, &vault_only(), &ring)?;
    assert!(text(&enc).starts_with("# app\nAPI_KEY=ENC[rsp1,"));
    assert_eq!(text(&decrypt(&enc, Format::Env, &ring, false)?), ENV);
    let vars = env_values(&enc, Format::Env, &ring)?;
    let names: Vec<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["API_KEY", "DB_URL", "EMPTY"]);
    assert_eq!(
        vars.get(1).map(|(_, v)| v.as_str()),
        Some("postgres://u:p@h/db")
    );
    Ok(())
}

#[test]
fn environment_reference_reads_require_permission_and_integrity_even_when_literal() -> Result<()> {
    let ring = Ring::new()?;
    let plain = br#"{"REF":"rs-pass://v/db/password","UNKNOWN":"rs-pass://v/absent/password"}"#;
    let enc = encrypt(plain, Format::Json, &vault_only(), &ring)?;
    let literal = env_values_with_resolution(&enc, Format::Json, &ring, false)?;
    assert_eq!(
        literal
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect::<Vec<_>>(),
        [
            ("REF", "rs-pass://v/db/password"),
            ("UNKNOWN", "rs-pass://v/absent/password"),
        ]
    );
    assert!(matches!(
        env_values(&enc, Format::Json, &ring),
        Err(Error::Reference(_))
    ));
    let tampered = text(&enc).replace("rs-pass://v/absent/password", "rs-pass://v/db/password");
    assert!(matches!(
        env_values_with_resolution(tampered.as_bytes(), Format::Json, &ring, false),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn binary_files_round_trip_whole() -> Result<()> {
    let ring = Ring::new()?;
    let data = [0u8, 159, 146, 150, 1, 2, 3];
    let enc = encrypt(&data, Format::Binary, &vault_only(), &ring)?;
    assert!(text(&enc).starts_with("rs-pass-file: 1\n"));
    assert_eq!(
        decrypt(&enc, Format::Binary, &ring, false)?.as_slice(),
        data
    );
    Ok(())
}

fn swap_values(enc: &str, a: &str, b: &str) -> String {
    // Swap the ENC tokens on the lines containing keys `a` and `b`.
    let token = |key: &str| {
        enc.lines()
            .find(|l| l.contains(&format!("\"{key}\"")))
            .and_then(|l| l.split('"').nth(3).map(str::to_owned))
            .unwrap_or_default()
    };
    let (ta, tb) = (token(a), token(b));
    enc.replace(&ta, "@@A@@")
        .replace(&tb, &ta)
        .replace("@@A@@", &tb)
}

#[test]
fn moving_removing_or_reordering_values_is_detected() -> Result<()> {
    let ring = Ring::new()?;
    let enc = text(&encrypt(
        JSON.as_bytes(),
        Format::Json,
        &vault_only(),
        &ring,
    )?);
    let swapped = swap_values(&enc, "host", "password");
    assert!(matches!(
        decrypt(swapped.as_bytes(), Format::Json, &ring, false),
        Err(Error::Integrity)
    ));

    let mut value: serde_json::Value = serde_json::from_str(&enc).map_err(|_| Error::Integrity)?;
    if let Some(db) = value.get_mut("db").and_then(|d| d.as_object_mut()) {
        db.remove("port");
    }
    let removed = serde_json::to_vec(&value).map_err(|_| Error::Integrity)?;
    assert!(matches!(
        decrypt(&removed, Format::Json, &ring, false),
        Err(Error::Integrity)
    ));

    let mut value: serde_json::Value = serde_json::from_str(&enc).map_err(|_| Error::Integrity)?;
    if let Some(list) = value
        .pointer_mut("/db/replicas")
        .and_then(|r| r.as_array_mut())
    {
        list.reverse();
    }
    let reordered = serde_json::to_vec(&value).map_err(|_| Error::Integrity)?;
    assert!(matches!(
        decrypt(&reordered, Format::Json, &ring, false),
        Err(Error::Integrity)
    ));

    let planted = enc.replace(
        "\"rs-pass://v/db/password\"",
        "\"rs-pass://v/other/secret\"",
    );
    assert!(matches!(
        decrypt(planted.as_bytes(), Format::Json, &ring, false),
        Err(Error::Integrity)
    ));
    let plain_added = enc.replacen("\"db\": {", "\"db\": {\n    \"extra\": \"plaintext\",", 1);
    assert!(matches!(
        decrypt(plain_added.as_bytes(), Format::Json, &ring, false),
        Err(Error::PlaintextValue(_))
    ));
    Ok(())
}

#[test]
fn wrong_recipient_cannot_open() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(JSON.as_bytes(), Format::Json, &vault_only(), &ring)?;
    let stranger = Ring::other_vault()?;
    assert!(matches!(
        decrypt(&enc, Format::Json, &stranger, false),
        Err(Error::NoRecipient)
    ));
    Ok(())
}

#[test]
fn user_recipient_opens_without_the_vault() -> Result<()> {
    let owner = Ring::new()?;
    let colleague = Ring::other_vault()?;
    let recipients = Recipients {
        vault: true,
        users: vec![colleague.user.public_key()?],
    };
    let enc = encrypt(ENV.as_bytes(), Format::Env, &recipients, &owner)?;
    assert_eq!(text(&decrypt(&enc, Format::Env, &colleague, false)?), ENV);
    // Removing the colleague re-wraps without them.
    let fingerprint = rs_pass_devsecrets::recipients(&enc, Format::Env)?
        .into_iter()
        .find_map(|r| match r {
            rs_pass_devsecrets::RecipientInfo::User { fingerprint } => Some(fingerprint),
            rs_pass_devsecrets::RecipientInfo::Vault { .. } => None,
        })
        .ok_or(Error::NoRecipient)?;
    let without = update_keys(&enc, Format::Env, &[], &[fingerprint], &owner)?;
    assert!(matches!(
        decrypt(&without, Format::Env, &colleague, false),
        Err(Error::NoRecipient)
    ));
    Ok(())
}

#[test]
fn edit_keeps_ciphertext_of_unchanged_values() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(ENV.as_bytes(), Format::Env, &vault_only(), &ring)?;
    let unchanged = reencrypt(&enc, ENV.as_bytes(), Format::Env, &ring)?;
    assert_eq!(text(&unchanged), text(&enc));
    let edited = reencrypt(
        &enc,
        ENV.replace("abc123", "xyz789").as_bytes(),
        Format::Env,
        &ring,
    )?;
    let (old, new) = (text(&enc), text(&edited));
    let differing: Vec<(&str, &str)> = old
        .lines()
        .zip(new.lines())
        .filter(|(a, b)| a != b)
        .collect();
    assert!(differing.iter().any(|(a, _)| a.starts_with("API_KEY=")));
    assert!(
        !differing.iter().any(|(a, _)| a.contains("DB_URL")),
        "unchanged value kept its ciphertext"
    );
    assert!(text(&decrypt(&edited, Format::Env, &ring, false)?).contains("xyz789"));
    Ok(())
}

#[test]
fn rotate_changes_every_ciphertext_and_vault_epoch_moves_forward() -> Result<()> {
    let mut ring = Ring::new()?;
    let enc = encrypt(ENV.as_bytes(), Format::Env, &vault_only(), &ring)?;
    let rotated = rotate(&enc, Format::Env, &ring)?;
    let token = |s: &str| {
        s.lines()
            .find(|l| l.starts_with("API_KEY="))
            .map(str::to_owned)
    };
    assert_ne!(token(&text(&enc)), token(&text(&rotated)));
    assert_eq!(text(&decrypt(&rotated, Format::Env, &ring, false)?), ENV);

    // Vault key rotation: old file still opens, updatekeys re-wraps to the new epoch.
    ring.keys.push(VaultKey::generate()?);
    assert_eq!(text(&decrypt(&enc, Format::Env, &ring, false)?), ENV);
    let rewrapped = update_keys(&enc, Format::Env, &[], &[], &ring)?;
    let epochs: Vec<u32> = rs_pass_devsecrets::recipients(&rewrapped, Format::Env)?
        .into_iter()
        .filter_map(|r| match r {
            rs_pass_devsecrets::RecipientInfo::Vault { epoch, .. } => Some(epoch),
            rs_pass_devsecrets::RecipientInfo::User { .. } => None,
        })
        .collect();
    assert_eq!(epochs, [2]);
    Ok(())
}

#[test]
fn already_encrypted_and_plaintext_inputs_are_refused() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(ENV.as_bytes(), Format::Env, &vault_only(), &ring)?;
    assert!(matches!(
        encrypt(&enc, Format::Env, &vault_only(), &ring),
        Err(Error::AlreadyEncrypted)
    ));
    assert!(matches!(
        decrypt(ENV.as_bytes(), Format::Env, &ring, false),
        Err(Error::NotEncrypted)
    ));
    Ok(())
}
