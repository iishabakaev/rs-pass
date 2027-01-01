use super::*;
use ssh_key::private::Ed25519Keypair;
use ssh_key::{Cipher, HashAlg, Kdf, LineEnding, PrivateKey};

const ENABLED: &str = "<AllowUseOfSshKey>true</AllowUseOfSshKey>";
const PASSWORD_TEST: &str = "KeePass fixture passphrase";

fn settings(selected: &str, flags: &str) -> String {
    format!(
        "<EntrySettings>{flags}<Location><SelectedType>{selected}</SelectedType><AttachmentName>id-key</AttachmentName></Location></EntrySettings>"
    )
}

#[test]
fn keeagent_current_and_legacy_entries_preserve_the_login_and_unlock_the_companion() -> TestResult {
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[12; 32]).into(), "fixture")?;
    let encrypted = key
        .encrypt_with(
            Cipher::Aes256Ctr,
            Kdf::Bcrypt {
                salt: vec![1; 16],
                rounds: 2,
            },
            31,
            PASSWORD_TEST,
        )?
        .to_openssh(LineEnding::LF)?;
    let xml = settings("attachment", ENABLED);
    let mut db = database();
    {
        let mut root = db.root_mut();
        for title in ["Modern", "Legacy"] {
            let mut entry = root.add_entry();
            fill_login(&mut entry, title, PASSWORD_TEST);
            entry.tags.push("operations".into());
            entry.add_attachment("id-key", Value::protected(encrypted.as_bytes().to_vec()));
            if title == "Modern" {
                let utf16 = xml
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect::<Vec<_>>();
                entry.add_attachment("KeeAgent.settings", Value::unprotected(utf16));
            } else {
                entry.set_protected("KeeAgent.Settings", &xml);
            }
        }
    }
    let bytes = saved(&db, DatabaseKey::new().with_password("pw"))?;
    let imported = import(&bytes, &options(Some(&SecretString::from("pw")), None))?;
    for title in ["Modern", "Legacy"] {
        let original = by_title(&imported.items, title)?;
        let ItemKind::Login(login) = &original.kind else {
            return Err("missing login".into());
        };
        assert_eq!(
            login.password.as_ref().map(SecretText::expose),
            Some(PASSWORD_TEST)
        );
        assert_eq!(
            original
                .attachments
                .get("id-key")
                .map(rs_pass_model::SecretBytes::expose),
            Some(encrypted.as_bytes())
        );
        let companion = by_title(&imported.items, &format!("{title} (SSH key)"))?;
        assert_eq!(companion.tags, original.tags);
        assert_eq!(companion.created, original.created);
        let ItemKind::SshKey(ssh) = &companion.kind else {
            return Err("missing ssh key".into());
        };
        assert_eq!(
            ssh.fingerprint,
            key.fingerprint(HashAlg::Sha256).to_string()
        );
        let pass = ssh.passphrase.as_ref().ok_or("missing passphrase")?;
        let recovered =
            PrivateKey::from_openssh(ssh.private_key.expose())?.decrypt(pass.expose())?;
        assert_eq!(recovered.key_data(), key.key_data());
    }
    Ok(())
}

#[test]
fn keeagent_preserves_non_utf8_comments_in_attachments_without_activating_the_keys() -> TestResult {
    let key = PrivateKey::new(
        Ed25519Keypair::from_seed(&[12; 32]).into(),
        b"ops\xffprod".as_slice(),
    )?;
    let encrypted = key.encrypt_with(
        Cipher::Aes256Ctr,
        Kdf::Bcrypt {
            salt: vec![1; 16],
            rounds: 2,
        },
        31,
        PASSWORD_TEST,
    )?;
    let cases = [
        ("plain", key.to_openssh(LineEnding::LF)?),
        ("encrypted", encrypted.to_openssh(LineEnding::LF)?),
    ];
    let mut db = database();
    {
        let mut root = db.root_mut();
        for (title, pem) in &cases {
            let mut entry = root.add_entry();
            fill_login(&mut entry, title, PASSWORD_TEST);
            entry.set_protected("KeeAgent.Settings", settings("attachment", ENABLED));
            entry.add_attachment("id-key", Value::protected(pem.as_bytes().to_vec()));
        }
    }
    let bytes = saved(&db, DatabaseKey::new().with_password("pw"))?;
    let imported = import(&bytes, &options(Some(&SecretString::from("pw")), None))?;
    assert!(
        imported
            .items
            .iter()
            .all(|item| !matches!(item.kind, ItemKind::SshKey(_)))
    );
    for (title, pem) in cases {
        let login = by_title(&imported.items, title)?;
        assert!(
            login
                .attachments
                .get("id-key")
                .is_some_and(|file| file.expose() == pem.as_bytes())
        );
        assert!(imported.warnings.iter().any(|w| {
            w.item == title && matches!(w.kind, WarningKind::SshKeyNotImported { .. })
        }));
    }
    Ok(())
}

#[test]
fn keeagent_keeps_originals_without_activating_external_or_restricted_keys() -> TestResult {
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&[13; 32]).into(), "")?
        .to_openssh(LineEnding::LF)?;
    let mut db = database();
    {
        let mut root = db.root_mut();
        for (title, xml) in [
            ("disabled", settings("attachment", "")),
            ("external", settings("file", ENABLED)),
            (
                "manual",
                settings(
                    "attachment",
                    &format!("{ENABLED}<AddAtDatabaseOpen>false</AddAtDatabaseOpen>"),
                ),
            ),
            (
                "restricted",
                settings(
                    "attachment",
                    &format!(
                        "{ENABLED}<UseConfirmConstraintWhenAdding>true</UseConfirmConstraintWhenAdding>"
                    ),
                ),
            ),
            ("certificate", settings("attachment", ENABLED)),
            ("sidecar", settings("attachment", ENABLED)),
            (
                "malformed",
                settings("attachment", ENABLED).replace("EntrySettings", "Other"),
            ),
        ] {
            let mut entry = root.add_entry();
            fill_login(&mut entry, title, PASSWORD_TEST);
            entry.set_protected("KeeAgent.Settings", &xml);
            entry.add_attachment("id-key", Value::protected(key.as_bytes().to_vec()));
            if title == "certificate" {
                entry.add_attachment("id-key-cert.pub", Value::unprotected(vec![1]));
            }
            if title == "sidecar" {
                entry.add_attachment("id-key.pub", Value::unprotected(vec![2]));
            }
        }
    }
    let bytes = saved(&db, DatabaseKey::new().with_password("pw"))?;
    let imported = import(&bytes, &options(Some(&SecretString::from("pw")), None))?;
    assert!(
        imported
            .items
            .iter()
            .all(|item| !matches!(item.kind, ItemKind::SshKey(_)))
    );
    for title in [
        "disabled",
        "external",
        "manual",
        "restricted",
        "certificate",
        "sidecar",
        "malformed",
    ] {
        assert_eq!(
            by_title(&imported.items, title)?
                .attachments
                .get("id-key")
                .map(rs_pass_model::SecretBytes::expose),
            Some(key.as_bytes())
        );
        let warned = imported
            .warnings
            .iter()
            .any(|w| w.item == title && matches!(w.kind, WarningKind::SshKeyNotImported { .. }));
        assert_eq!(warned, title != "disabled");
    }
    Ok(())
}

// Synthetic PuTTYgen 0.85 keys. Fingerprints come from its public-key export via ssh-keygen.
const PPK_CASES: &[(&str, &str, &str, bool)] = &[
    (
        "PPK2 Ed25519",
        include_str!("../../../tests/fixtures/putty/v2.ppk"),
        "SHA256:lWT5pofbdw7mIEdiDfsRl0mNPRrIqVQ0kOSE+6gIA0A",
        true,
    ),
    (
        "PPK3 P256",
        include_str!("../../../tests/fixtures/putty/v3.ppk"),
        "SHA256:kIQgZABKL7h3i42o/IMVj89y61wqE9g2EilrJAOpiUg",
        true,
    ),
    (
        "PPK3 P384",
        include_str!("../../../tests/fixtures/putty/plain384.ppk"),
        "SHA256:pKlrJVaAZCYNFJp115zcSFPGztE1cZMq+bUHBklgzDA",
        false,
    ),
    (
        "PPK3 P521",
        include_str!("../../../tests/fixtures/putty/plain521.ppk"),
        "SHA256:8nLSIx68a7l3Sels7XR2iTlBUUROtPQVi/WFwx/ekoE",
        false,
    ),
];
const PPK_PASS: &str = "rs-pass test fixture";

#[test]
fn keeagent_putty_keys_retain_the_original_and_sign_with_the_advertised_identity() -> TestResult {
    let mut db = database();
    {
        let mut root = db.root_mut();
        for &(title, ppk, _, _) in PPK_CASES {
            let mut entry = root.add_entry();
            fill_login(&mut entry, title, PPK_PASS);
            entry.set_protected("KeeAgent.Settings", settings("attachment", ENABLED));
            entry.add_attachment("id-key", Value::protected(ppk.as_bytes().to_vec()));
        }
    }
    let bytes = saved(&db, DatabaseKey::new().with_password("pw"))?;
    let imported = import(&bytes, &options(Some(&SecretString::from("pw")), None))?;
    for &(title, ppk, fingerprint, encrypted) in PPK_CASES {
        let source = by_title(&imported.items, title)?;
        assert!(
            source
                .attachments
                .get("id-key")
                .is_some_and(|file| file.expose() == ppk.as_bytes())
        );
        let companion = by_title(&imported.items, &format!("{title} (SSH key)"))?;
        let ItemKind::SshKey(key) = &companion.kind else {
            return Err("missing SSH key".into());
        };
        assert_eq!(key.fingerprint, fingerprint);
        assert_eq!(
            key.passphrase.as_ref().map(SecretText::expose),
            encrypted.then_some(PPK_PASS)
        );
        let stored = PrivateKey::from_openssh(key.private_key.expose())?;
        assert_eq!(stored.is_encrypted(), encrypted);
        let unlocked = if encrypted {
            stored.decrypt(PPK_PASS)?
        } else {
            stored
        };
        let sig = unlocked.sign("rs-pass-test", HashAlg::Sha256, b"fixture")?;
        let public = ssh_key::PublicKey::from_openssh(&key.public_key)?;
        assert_eq!(public.fingerprint(HashAlg::Sha256).to_string(), fingerprint);
        public.verify("rs-pass-test", b"fixture", &sig)?;
    }
    Ok(())
}

#[test]
fn keeagent_preserves_unusable_putty_keys_and_warns_without_activating_them() -> TestResult {
    let ppk = PPK_CASES[1].1;
    let cases = [
        (
            "different public key",
            include_str!("../../../tests/fixtures/putty/mismatch.ppk").to_owned(),
            PPK_PASS,
            "PuTTY public key differs from the private key",
        ),
        (
            "changed comment",
            ppk.replace("rs-pass-test-fixture", "changed"),
            PPK_PASS,
            "PuTTY key authentication failed",
        ),
        (
            "wrong pass",
            ppk.to_owned(),
            "incorrect",
            "PuTTY key authentication failed",
        ),
        (
            "oversized KDF",
            ppk.replace("Argon2-Memory: 64", "Argon2-Memory: 4294967295"),
            PPK_PASS,
            "SSH key derivation exceeds the import limit",
        ),
    ];
    let mut db = database();
    {
        let mut root = db.root_mut();
        for (title, file, pass, _) in &cases {
            let mut entry = root.add_entry();
            fill_login(&mut entry, title, pass);
            entry.set_protected("KeeAgent.Settings", settings("attachment", ENABLED));
            entry.add_attachment("id-key", Value::protected(file.as_bytes().to_vec()));
        }
    }
    let bytes = saved(&db, DatabaseKey::new().with_password("pw"))?;
    let imported = import(&bytes, &options(Some(&SecretString::from("pw")), None))?;
    assert!(
        imported
            .items
            .iter()
            .all(|item| !matches!(item.kind, ItemKind::SshKey(_)))
    );
    for (title, file, _, expected) in cases {
        assert!(
            by_title(&imported.items, title)?
                .attachments
                .get("id-key")
                .is_some_and(|f| f.expose() == file.as_bytes())
        );
        assert!(imported.warnings.iter().any(|w| w.item == title && matches!(&w.kind, WarningKind::SshKeyNotImported { reason } if *reason == expected)));
    }
    Ok(())
}
