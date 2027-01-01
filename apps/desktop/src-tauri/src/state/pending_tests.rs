use super::*;
use crate::commands::{
    account, sync,
    tests::{PASSWORD, session},
    vault,
};
use rs_pass_model::{SecretText, Totp};
use rs_pass_vault::Scope;
use secrecy::SecretString;

fn code() -> Totp {
    rs_pass_otp::parse_uri(SecretText::from(
        "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP".to_owned(),
    ))
    .expect("fixture")
}

#[test]
fn reset_forgets_an_unseen_link_and_invalidates_the_old_attempt() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut s = session(&dir);
    let native = Arc::new(Mutex::new(Some("incoming transfer")));
    let inbox = native.clone();
    s.clear_native_pending = Some(Box::new(move || {
        inbox.lock().expect("inbox").take();
        Ok(())
    }));
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let id = s.with_vault(|v| Ok(v.id()))?;
    let key = s.key_store.load(id)?.expect("test key");
    s.lock();
    let link = "otpauth://totp/test?secret=JBSWY3DPEHPK3PXP";
    let receipt = crate::item_view::now().0 - 9 * 60_000;
    s.hold_setup(link, Some(("first".into(), receipt)))?;
    vault::unlock(&s, &pw, None)?;
    s.lock();
    vault::unlock(&s, &pw, None)?;
    {
        let queue = s.pending_code();
        let waiting = queue
            .as_ref()
            .expect("unseen setup survives ordinary locks");
        assert_eq!(waiting.id, "first");
        assert!((1..=60_000).contains(&waiting.remaining_ms()));
    }
    assert!(native.lock().expect("token").is_some());
    s.lock();
    #[cfg(desktop)]
    assert!(s.with_locked_indexes(|indexes| Ok(!indexes.is_empty()))?);
    let generation = s.generation();
    let moved = vault::reset(&s)?;
    assert!(native.lock().expect("token").is_none());
    assert!(s.with_locked_indexes(|indexes| Ok(indexes.is_empty()))?);
    assert!(s.pending_code().is_none());
    assert_ne!(generation, s.generation());
    vault::create(&s, &pw)?;
    assert!(s.hold_setup(link, Some(("first".into(), receipt))).is_err());
    assert!(s.pending_code().is_none());
    assert!(s.with_vault(|v| Ok(v.items(Scope::All)?.is_empty()))?);
    let old = Vault::unlock(&PathBuf::from(moved).join("vault.rspass"), &pw, &key)?;
    assert_eq!(old.id(), id);
    assert_eq!(old.items(Scope::All)?.len(), 0);
    Ok(())
}

#[test]
fn reconnect_drops_shown_setup_and_both_picked_files() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let shared = tempfile::tempdir().expect("synced folder");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    let kit = vault::create(&s, &pw)?.emergency_kit;
    let personal = s.with_vault(|v| {
        v.sync_attach(shared.path())?;
        Ok(v.id())
    })?;
    sync::sync_once(&s, personal)?;
    let mut setup = PendingCode::new(code());
    setup.shown = true;
    *s.pending_code() = Some(setup);
    *s.pending_import() = PendingImport {
        file: Some(Zeroizing::new(vec![1])),
        keyfile: Some(Zeroizing::new(vec![2])),
    };
    account::rejoin(&s, &pw, &SecretString::from(kit.secret_key))?;
    assert!(s.is_unlocked());
    assert!(s.pending_import().file.is_none());
    assert!(s.pending_import().keyfile.is_none());
    assert!(s.pending_code().is_none());
    Ok(())
}
