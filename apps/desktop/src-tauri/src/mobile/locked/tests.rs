use std::io;
use std::sync::Mutex;

use rs_pass_model::{ItemKind, Passkey, SecretBytes, Timestamp, UrlRule};
use rs_pass_vault::{Scope, Vault, new_login, travel};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::commands::{
    tests::{PASSWORD, session},
    vault,
};
use crate::error::CommandResult;

pub(super) const IOS: bool = true;

#[derive(Clone)]
pub(crate) struct Identity {
    pub service: String,
    pub username: String,
    pub record: String,
    pub time_code: bool,
    pub credential_id: Option<Vec<u8>>,
    pub user_handle: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct AppHandle {
    rows: Mutex<Vec<Identity>>,
    key: Mutex<Option<[u8; 32]>>,
}

impl AppHandle {
    pub(super) fn rs_pass(&self) -> &Self {
        self
    }

    pub(super) fn suggest_key(&self) -> io::Result<Zeroizing<[u8; 32]>> {
        let mut key = self.key.lock().map_err(|_| io::ErrorKind::Other)?;
        Ok(Zeroizing::new(*key.get_or_insert([1; 32])))
    }

    pub(super) fn suggest_key_delete(&self) -> io::Result<()> {
        self.key.lock().map_err(|_| io::ErrorKind::Other)?.take();
        Ok(())
    }

    pub(super) fn identities_clear(&self) -> io::Result<()> {
        self.identities_replace(&[])
    }

    pub(super) fn identities_replace(&self, rows: &[Identity]) -> io::Result<()> {
        let mut current = self.rows.lock().map_err(|_| io::ErrorKind::Other)?;
        rows.clone_into(&mut current);
        Ok(())
    }

    fn empty(&self) -> bool {
        self.rows.lock().expect("store").is_empty()
    }
}

#[test]
fn refresh_replaces_only_eligible_identities_with_the_passkeys_own_metadata() -> CommandResult<()> {
    let dir = tempfile::tempdir().expect("tempdir");
    let s = session(&dir);
    let pw = SecretString::from(PASSWORD);
    vault::create(&s, &pw)?;
    let mut writer = s.with_vault(|v| Ok(Vault::unlock_with_key(&s.vault_path, v.kek())?))?;
    let mut item = new_login(
        "https://example.test",
        "login",
        "test",
        None,
        UrlRule::Domain,
    )
    .expect("login");
    let id = item.id;
    let ItemKind::Login(login) = &mut item.kind else {
        panic!("login")
    };
    login.urls.clear();
    login.password = None;
    login.passkeys.push(Passkey {
        rp_id: "rp.example.test".into(),
        user_handle: vec![4, 5, 6],
        user_name: "passkey-user".into(),
        user_display_name: None,
        credential_id: vec![7; 16],
        private_key: SecretBytes::from(vec![1; 32]),
        sign_count: 0,
        created: Timestamp(1_700_000_000_000),
        discoverable: true,
    });
    writer.put(item.clone())?;
    let app = AppHandle::default();
    let refresh = || super::refresh(&app, &s);
    refresh()?;
    {
        let rows = app.rows.lock().expect("store");
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.record, format!("{}/{id}", writer.id()));
        assert_eq!(row.service, "rp.example.test");
        assert_eq!(row.username, "passkey-user");
        assert!(!row.time_code);
        assert_eq!(row.credential_id.as_deref(), Some([7; 16].as_slice()));
        assert_eq!(row.user_handle, [4, 5, 6]);
    }

    let mut hidden = item.clone();
    if let ItemKind::Login(login) = &mut hidden.kind {
        login.hide_while_locked = true;
    }
    writer.put(hidden)?;
    refresh()?;
    assert!(app.empty());
    writer.put(item)?;
    refresh()?;
    assert!(!app.empty());
    writer.set_suggest_while_locked(false)?;
    refresh()?;
    assert!(app.empty());
    writer.set_suggest_while_locked(true)?;
    refresh()?;
    assert!(!app.empty());
    s.prefs.update(|p| p.suggest_locked_off = true)?;
    refresh()?;
    assert!(app.empty());
    assert!(app.key.lock().expect("key").is_none());
    s.prefs.update(|p| p.suggest_locked_off = false)?;
    refresh()?;
    assert!(!app.empty());
    travel::enable(&s.data_dir, writer.kek(), &[writer.id()])?;
    s.lock();
    vault::unlock(&s, &pw, None)?;
    refresh()?;
    assert!(app.empty());
    travel::disable(&s.data_dir, writer.kek())?;
    drop(writer);
    s.lock();
    vault::unlock(&s, &pw, None)?;
    refresh()?;
    assert!(!app.empty());
    s.lock();
    vault::reset(&s)?;
    super::forget(&app);
    assert!(app.empty());
    assert!(app.key.lock().expect("key").is_none());
    vault::create(&s, &pw)?;
    refresh()?;
    assert!(app.empty());
    assert!(s.with_vault(|v| Ok(v.items(Scope::All)?.is_empty()))?);
    Ok(())
}
