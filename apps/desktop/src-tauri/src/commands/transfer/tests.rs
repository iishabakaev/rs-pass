use rs_pass_model::{ItemKind, Passkey, SecretBytes, Timestamp};
use secrecy::SecretString;
use zeroize::Zeroizing;

use super::{ExportFormat, ImportFormat};
use crate::commands::tests::{PASSWORD, login, session};
use crate::commands::{items, vault};
use crate::error::{CommandResult, ErrorCode};
use crate::item_view::ItemFilter;
use crate::state::Session;

#[test]
fn picker_result_after_lock_and_unlock_cannot_restore_pending_secrets() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let password = SecretString::from(PASSWORD);
    vault::create(&s, &password)?;
    let generation = s.generation();
    super::set_picked(&s, generation, |p| {
        p.keyfile = Some(Zeroizing::new(vec![1]));
    })?;
    assert!(s.lock());
    vault::unlock(&s, &password, None)?;
    let error = super::set_picked(&s, generation, |p| {
        p.file = Some(Zeroizing::new(vec![2]));
        p.keyfile = Some(Zeroizing::new(vec![3]));
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Locked);
    assert!(s.pending_import().file.is_none());
    assert!(s.pending_import().keyfile.is_none());
    Ok(())
}

#[test]
fn native_export_imports_back_and_never_overwrites() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    items::create(&s, &login(Some("s3cret")))?;
    let file = dir.path().join("export.rspx");
    let export_password = SecretString::from("export password");

    let exported = super::export(
        &s,
        None,
        &file,
        ExportFormat::Native,
        Some(&export_password),
    )?;
    assert_eq!(exported.count, 1);
    let again = super::export(&s, None, &file, ExportFormat::Csv, None).unwrap_err();
    assert_eq!(again.code, ErrorCode::FileExists);

    s.pending_import().file = Some(Zeroizing::new(std::fs::read(&file).expect("export file")));
    let missing = super::import(&s, None, ImportFormat::RsPassNative, None).unwrap_err();
    assert_eq!(missing.code, ErrorCode::PasswordRequired);
    let imported = super::import(&s, None, ImportFormat::RsPassNative, Some(&export_password))?;
    assert_eq!((imported.added, imported.trashed), (1, 0));
    assert_eq!(items::list(&s, &ItemFilter::default())?.len(), 2);
    Ok(())
}

#[test]
fn native_file_contains_the_other_sessions_active_snapshot() -> CommandResult<()> {
    use rs_pass_import_export::{Format, ImportOptions};
    use rs_pass_model::UrlRule;
    use rs_pass_vault::{Vault, new_login};

    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let old = crate::item_view::parse_id(&items::create(&s, &login(Some("test")))?)?;
    let restored = new_login("https://a.test", "ann", "pw", None, UrlRule::Domain).expect("login");
    let fresh = new_login("https://z.test", "ann", "pw", None, UrlRule::Domain).expect("login");
    let expected = [restored.id, fresh.id];
    s.with_vault(|v| {
        v.put(restored)?;
        Ok(v.trash(expected[0])?)
    })?;
    let mut writer = s.with_vault(|v| Ok(Vault::unlock_with_key(&s.vault_path, v.kek())?))?;
    writer.put(fresh)?;
    writer.restore(expected[0])?;
    writer.trash(old)?;
    let ids = s.with_vault(|v| {
        Ok(v.export()
            .map(|r| r.map(|item| item.id))
            .collect::<Result<Vec<_>, _>>()?)
    })?;
    let file = dir.path().join("snapshot.rspx");
    let password = SecretString::from("export");
    let exported = super::export(&s, None, &file, ExportFormat::Native, Some(&password))?;
    let options = ImportOptions {
        vault_id: writer.id(),
        now: super::now(),
        password: Some(&password),
        keyfile: None,
    };
    let read = rs_pass_import_export::import(
        Format::RsPassNative,
        &std::fs::read(file).expect("file"),
        &options,
    )
    .expect("read native file");
    assert_eq!(ids, expected);
    assert_eq!(exported.count, 2);
    let titles: Vec<_> = read.items.iter().map(|item| item.title.as_str()).collect();
    assert_eq!(titles, ["a.test", "z.test"]);
    assert!(read.items.iter().all(|item| item.deleted_at.is_none()));
    Ok(())
}

/// Login `id` with the given passkey credential ids (a stand-in for ones made on websites).
fn set_passkeys(s: &Session, id: &str, credentials: &[u8]) -> CommandResult<()> {
    let id = crate::item_view::parse_id(id)?;
    s.with_item_vault(id, |v| {
        let mut item = v.get(id)?;
        if let ItemKind::Login(l) = &mut item.kind {
            l.passkeys = credentials
                .iter()
                .map(|&c| Passkey {
                    rp_id: "github.com".into(),
                    user_handle: vec![c],
                    user_name: "octo".into(),
                    user_display_name: None,
                    credential_id: vec![c; 16],
                    private_key: SecretBytes::from(p256_key()),
                    sign_count: 0,
                    created: Timestamp(1_700_000_000_000),
                    discoverable: true,
                })
                .collect();
        }
        Ok(v.put(item)?)
    })
}

/// A P-256 private key as PKCS#8 DER, as CXF requires for passkeys.
fn p256_key() -> Vec<u8> {
    rs_pass_passkey::create(
        &rs_pass_passkey::origin_of("https://github.com").expect("origin"),
        r#"{"rp":{"id":"github.com","name":"GitHub"},"user":{"id":"AQ","name":"octo","displayName":"octo"},"challenge":"AA","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#,
        &[],
        true,
        Timestamp(0),
    )
    .expect("passkey")
    .0
    .private_key
    .expose()
    .to_vec()
}

#[test]
fn skipping_duplicates_adds_their_passkeys_to_the_vault_login() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    let id = items::create(&s, &login(Some("s3cret")))?;
    set_passkeys(&s, &id, &[1, 2])?;
    let file = dir.path().join("export.cxf.json");
    super::export(&s, None, &file, ExportFormat::Cxf, None)?;
    set_passkeys(&s, &id, &[2])?;
    let bytes = std::fs::read(&file).expect("export file");

    s.pending_import().file = Some(Zeroizing::new(bytes.clone()));
    let preview = super::preview(&s, None, ImportFormat::Cxf, None)?;
    assert_eq!((preview.duplicates.len(), preview.passkeys_to_add), (1, 1));
    assert!(!preview.duplicates[0].identical, "same site and username");
    let result = super::import_new(&s, None, ImportFormat::Cxf, None)?;
    assert_eq!(
        (result.added, result.skipped, result.passkeys_added),
        (0, 1, 1)
    );
    assert_eq!(items::get(&s, &id)?.passkeys.len(), 2);
    Ok(())
}

#[test]
fn cxf_export_imports_back() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    vault::create(&s, &SecretString::from(PASSWORD))?;
    items::create(&s, &login(Some("s3cret")))?;
    let file = dir.path().join("export.cxf.json");

    let exported = super::export(&s, None, &file, ExportFormat::Cxf, None)?;
    assert_eq!((exported.count, exported.warnings.len()), (1, 0));
    let bytes = std::fs::read(&file).expect("export file");
    let picked = rs_pass_import_export::detect(Some("export.cxf.json"), &bytes);
    assert_eq!(picked, Some(rs_pass_import_export::Format::Cxf));

    s.pending_import().file = Some(Zeroizing::new(bytes.clone()));
    let imported = super::import(&s, None, ImportFormat::Cxf, None)?;
    assert_eq!((imported.added, imported.warnings.len()), (1, 0));
    assert_eq!(items::list(&s, &ItemFilter::default())?.len(), 2);
    assert!(s.pending_import().file.is_none());

    // Plaintext file contents never outlive the unlocked session.
    s.pending_import().file = Some(Zeroizing::new(bytes));
    s.lock();
    assert!(s.pending_import().file.is_none());
    Ok(())
}
