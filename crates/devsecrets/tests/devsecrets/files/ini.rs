//! INI business scenarios through the shared encryption engine.

use proptest::prelude::*;
use rs_pass_crypto::SymmetricKey as _;
use rs_pass_devsecrets::{RecipientInfo, recipients};

use super::{Error, Format, Result, Ring, VaultKey, decrypt, encrypt, env_values};
use super::{reencrypt, rotate, text, update_keys, vault_only};

const PLAIN: &str = concat!(
    "TOKEN=rs-pass://v/db/password\n",
    "db=root-value\n\n",
    "[db]\n",
    "User=app\n",
    "password=s3cret #; literal\n",
    "shared=rs-pass://v/db/password\n",
    "path=C:\\apps\\config\n",
    "quoted=\"literal quotes\"\n",
    "empty=\n",
    "port=05432\n\n",
    "[db.replica]\n",
    "password=another-secret\n",
);

fn cipher_lines(encrypted: &str) -> Vec<&str> {
    encrypted.lines().filter(|l| l.contains("=ENC[")).collect()
}

#[test]
fn sections_secrets_and_references_round_trip() -> Result<()> {
    let ring = Ring::new()?;
    let input = format!("; application config\r\n  # local comment\r\n{PLAIN}")
        .replace("User=app", " User = app ")
        .replace("[db]", " [ db ] ");
    let encrypted = encrypt(input.as_bytes(), Format::Ini, &vault_only(), &ring)?;
    let shown = text(&encrypted);
    assert_eq!(cipher_lines(&shown).len(), 8);
    assert!(shown.contains("[db.replica]\npassword=ENC[rsp1,"));
    assert!(!shown.contains("s3cret") && !shown.contains("application config"));
    assert!(shown.contains("TOKEN=rs-pass://v/db/password"));
    assert_eq!(
        text(&decrypt(&encrypted, Format::Ini, &ring, false)?),
        PLAIN
    );
    assert_eq!(
        text(&decrypt(&encrypted, Format::Ini, &ring, true)?),
        PLAIN.replace("rs-pass://v/db/password", "from-vault")
    );
    let vars = env_values(&encrypted, Format::Ini, &ring)?;
    assert_eq!(vars.len(), 2);
    assert_eq!(
        vars.first().map(|(k, v)| (k.as_str(), v.as_str())),
        Some(("TOKEN", "from-vault"))
    );
    assert_eq!(Format::from_name("/configs/app.rs-pass.INI"), Format::Ini);
    Ok(())
}

#[test]
fn edit_keeps_unchanged_values_and_rejects_ambiguous_replacement() -> Result<()> {
    let ring = Ring::new()?;
    let encrypted = encrypt(PLAIN.as_bytes(), Format::Ini, &vault_only(), &ring)?;
    let plain = decrypt(&encrypted, Format::Ini, &ring, false)?;
    assert_eq!(
        reencrypt(&encrypted, &plain, Format::Ini, &ring)?,
        encrypted
    );
    let edited = reencrypt(
        &encrypted,
        PLAIN.replace("s3cret", "changed").as_bytes(),
        Format::Ini,
        &ring,
    )?;
    let before = text(&encrypted);
    let after = text(&edited);
    let changes: Vec<_> = cipher_lines(&before)
        .into_iter()
        .zip(cipher_lines(&after))
        .filter(|(a, b)| a != b)
        .collect();
    assert_eq!(changes.len(), 1);
    assert!(changes.iter().all(|(a, _)| a.starts_with("password=")));
    assert_eq!(
        text(&decrypt(&edited, Format::Ini, &ring, false)?),
        PLAIN.replace("s3cret", "changed")
    );
    assert!(matches!(
        reencrypt(
            &encrypted,
            b"[db]\npassword=one\npassword=two\n",
            Format::Ini,
            &ring
        ),
        Err(Error::Parse { .. })
    ));
    Ok(())
}

#[test]
fn recipient_changes_and_rotation_preserve_ini_values() -> Result<()> {
    let mut owner = Ring::new()?;
    let colleague = Ring::other_vault()?;
    let encrypted = encrypt(PLAIN.as_bytes(), Format::Ini, &vault_only(), &owner)?;
    assert!(matches!(
        decrypt(&encrypted, Format::Ini, &colleague, false),
        Err(Error::NoRecipient)
    ));
    owner.keys.push(VaultKey::generate()?);
    let added = update_keys(
        &encrypted,
        Format::Ini,
        &[colleague.user.public_key()?],
        &[],
        &owner,
    )?;
    assert_eq!(cipher_lines(&text(&encrypted)), cipher_lines(&text(&added)));
    assert_eq!(
        text(&decrypt(&added, Format::Ini, &colleague, false)?),
        PLAIN
    );
    assert!(
        recipients(&added, Format::Ini)?.contains(&RecipientInfo::Vault {
            vault: owner.vault,
            epoch: 2
        })
    );
    let rotated = rotate(&added, Format::Ini, &owner)?;
    assert!(
        cipher_lines(&text(&added))
            .iter()
            .zip(cipher_lines(&text(&rotated)))
            .all(|(a, b)| *a != b)
    );
    assert_eq!(
        text(&decrypt(&rotated, Format::Ini, &colleague, false)?),
        PLAIN
    );
    let fingerprint = recipients(&rotated, Format::Ini)?
        .into_iter()
        .find_map(|r| match r {
            RecipientInfo::User { fingerprint } => Some(fingerprint),
            RecipientInfo::Vault { .. } => None,
        })
        .ok_or(Error::NoRecipient)?;
    let removed = update_keys(&rotated, Format::Ini, &[], &[fingerprint], &owner)?;
    assert!(matches!(
        decrypt(&removed, Format::Ini, &colleague, false),
        Err(Error::NoRecipient)
    ));
    assert_eq!(text(&decrypt(&removed, Format::Ini, &owner, false)?), PLAIN);
    Ok(())
}

#[test]
fn tampering_cannot_move_drop_or_replace_ini_values() -> Result<()> {
    let ring = Ring::new()?;
    let encrypted = text(&encrypt(
        PLAIN.as_bytes(),
        Format::Ini,
        &vault_only(),
        &ring,
    )?);
    let without_port = encrypted
        .lines()
        .filter(|l| !l.starts_with("port="))
        .collect::<Vec<_>>()
        .join("\n");
    for tampered in [
        encrypted.replace("[db]", "[moved]"),
        encrypted.replace("User=", "user="),
        encrypted.replace("rs-pass://v/db/password", "rs-pass://v/other/password"),
        without_port,
    ] {
        assert!(matches!(
            decrypt(tampered.as_bytes(), Format::Ini, &ring, false),
            Err(Error::Integrity)
        ));
    }
    let duplicate_meta = encrypted.replace("rs_pass=", "rs_pass=invalid\nrs_pass=");
    assert!(matches!(
        decrypt(duplicate_meta.as_bytes(), Format::Ini, &ring, false),
        Err(Error::Parse { .. })
    ));
    let malformed_meta = encrypted.replace("rs_pass=", "rs_pass=!");
    assert!(matches!(
        decrypt(malformed_meta.as_bytes(), Format::Ini, &ring, false),
        Err(Error::Parse { .. })
    ));
    let added_plaintext = format!("UNSAFE=plaintext\n{encrypted}");
    assert!(matches!(
        decrypt(added_plaintext.as_bytes(), Format::Ini, &ring, false),
        Err(Error::PlaintextValue(_))
    ));
    Ok(())
}

#[test]
fn unsafe_ini_input_is_rejected_without_disclosing_values() -> Result<()> {
    let ring = Ring::new()?;
    for input in [
        "key=secret-marker\nkey=second\n",
        "[db]\nkey=secret-marker\n[db]\nother=second\n",
        "[]\nkey=secret-marker\n",
        "bare-secret-marker\nkey=value\n",
        "  bare-secret-marker\n",
        "key:secret-marker\n",
        "key=secret-marker\\\ncontinued\n",
        "key=secret-marker\n  continuation\n",
        "[db] trailing-secret-marker\nkey=value\n",
        "[db][other]\nkey=secret-marker\n",
        "key=secret-marker\0\n",
        "key=secret-marker\rhidden=value\n",
    ] {
        let result = encrypt(input.as_bytes(), Format::Ini, &vault_only(), &ring);
        let error = result.expect_err("ambiguous INI must fail");
        assert!(matches!(error, Error::Parse { .. }));
        assert!(!error.to_string().contains("secret-marker"));
    }
    Ok(())
}

#[test]
fn unrepresentable_resolved_reference_fails_without_changing_its_value() -> Result<()> {
    let ring = Ring::new()?;
    for field in ["multiline", "padded", "continuation"] {
        let input = format!("[database]\npassword=rs-pass://v/db/{field}\n");
        let encrypted = encrypt(input.as_bytes(), Format::Ini, &vault_only(), &ring)?;
        assert_eq!(
            text(&decrypt(&encrypted, Format::Ini, &ring, false)?),
            input
        );
        assert!(matches!(
            decrypt(&encrypted, Format::Ini, &ring, true),
            Err(Error::Parse { .. })
        ));
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn ini_string_values_round_trip(value in "[a-zA-Z0-9 #;='\"\\\\:._äΩ中🔐-]{0,80}") {
        let ring = Ring::new()?;
        // Prefix/suffix keep generated whitespace and backslashes inside the value.
        let input = format!("[service]\nsecret=x{value}z\n");
        let encrypted = encrypt(input.as_bytes(), Format::Ini, &vault_only(), &ring)?;
        prop_assert_eq!(text(&decrypt(&encrypted, Format::Ini, &ring, false)?), input);
    }
}
