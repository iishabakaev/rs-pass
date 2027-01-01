//! Vault location, unlock (master password or unlock session), Secret Key lookup.

pub(crate) mod agent;
#[cfg(unix)]
mod harden;
#[cfg(unix)]
pub(crate) mod mcp;
#[cfg(unix)]
pub(crate) mod serve;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context as _;
use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_model::{Hlc, VaultId};
use rs_pass_vault::{FileSecretKeyStore, OsKeyring, SecretKeyStore, Vault, VaultProfile};
use secrecy::SecretString;
use zeroize::Zeroizing;

use crate::input::Input;

/// Reject V2 before any account, session or locked command can have side effects.
/// A missing file can be a new destination or an account vault name.
pub(crate) fn require_v1(path: &Path) -> anyhow::Result<()> {
    if path.try_exists()? && VaultProfile::inspect(path)? == VaultProfile::V2 {
        anyhow::bail!("this file requires `rs-pass --vault <FILE> local-v2`");
    }
    Ok(())
}

/// OS credential store, else a 0600 file in the data dir; built once, shared by every vault
/// the command opens (rollback guard).
#[derive(Clone)]
struct KeyStore(Arc<dyn SecretKeyStore + Send + Sync>);

impl SecretKeyStore for KeyStore {
    fn load(&self, vault: VaultId) -> rs_pass_vault::Result<Option<SecretKey>> {
        self.0.load(vault)
    }

    fn save(&self, vault: VaultId, key: &SecretKey) -> rs_pass_vault::Result<()> {
        self.0.save(vault, key)
    }

    fn forget(&self, vault: VaultId) -> rs_pass_vault::Result<()> {
        self.0.forget(vault)
    }

    fn load_head(&self, vault: VaultId) -> rs_pass_vault::Result<Option<Hlc>> {
        self.0.load_head(vault)
    }

    fn save_head(&self, vault: VaultId, head: Hlc) -> rs_pass_vault::Result<()> {
        self.0.save_head(vault, head)
    }
}

pub(crate) struct Context {
    pub(crate) path: PathBuf,
    /// How `--vault` named `path`, for the error when it does not exist.
    wanted: Wanted,
    pub(crate) input: Input,
    /// `None` with `--no-keystore`.
    store: Option<KeyStore>,
    secret_key_file: Option<PathBuf>,
    accept_rollback: bool,
    pub(crate) yubikey: bool,
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("path", &self.path)
            .field("wanted", &self.wanted)
            .field("keystore", &self.store.is_some())
            .field("secret_key_file", &self.secret_key_file)
            .field("accept_rollback", &self.accept_rollback)
            .finish_non_exhaustive()
    }
}

impl Context {
    pub(crate) fn new(
        vault: Option<PathBuf>,
        password_stdin: bool,
        no_keystore: bool,
        secret_key_file: Option<PathBuf>,
        accept_rollback: bool,
    ) -> anyhow::Result<Self> {
        let (path, wanted) = match vault {
            Some(path) => resolve(path)?,
            None => (
                rs_pass_vault::default_path().context(NO_HOME)?,
                Wanted::Default,
            ),
        };
        Ok(Self {
            path,
            wanted,
            input: Input::new(password_stdin),
            store: if no_keystore { None } else { key_store() },
            secret_key_file,
            accept_rollback,
            yubikey: false,
        })
    }

    /// Open an older vault file on purpose (a restored backup).
    pub(crate) fn accept_rollback(&mut self) {
        self.accept_rollback = true;
    }

    /// Master password; required.
    pub(crate) fn password(&mut self, label: &str) -> anyhow::Result<SecretString> {
        let value = self
            .input
            .secret(label)?
            .context("master password is empty")?;
        Ok(SecretString::from(value))
    }

    /// Unlocked vault: through the unlock session if one is set, else asked.
    pub(crate) fn unlock(&mut self) -> anyhow::Result<Vault> {
        Ok(self.unlock_account()?.0)
    }

    /// Always asks the master password (export, sharing: as the desktop does).
    pub(crate) fn unlock_fresh(&mut self) -> anyhow::Result<Vault> {
        Ok(self.unlock_account_fresh()?.0)
    }

    /// Unlocked vault plus its checked KEK and Secret Key (to add vaults to the account).
    pub(crate) fn unlock_account(&mut self) -> anyhow::Result<(Vault, Kek, SecretKey)> {
        if let Some(unlocked) = self.session_keys()? {
            return Ok(unlocked);
        }
        self.unlock_account_fresh()
    }

    /// [`Self::unlock_account`] without the unlock session.
    pub(crate) fn unlock_account_fresh(&mut self) -> anyhow::Result<(Vault, Kek, SecretKey)> {
        let (_, secret_key, kek) = self.credentials()?;
        let vault = self.open_with(&self.path, &kek)?;
        Ok((vault, kek, secret_key))
    }

    /// Keys from the session in `RS_PASS_SESSION`; never with `--password-stdin`. `None`
    /// (asked as without a session) if it is gone, refuses this process, or does not open
    /// this vault.
    fn session_keys(&self) -> anyhow::Result<Option<(Vault, Kek, SecretKey)>> {
        let Some(socket) = agent::from_env().filter(|_| !self.yubikey && self.input.is_terminal())
        else {
            return Ok(None);
        };
        let (kek, secret_key) = match agent::keys(&socket) {
            Ok(keys) => keys,
            Err(agent::NoKeys::Gone) => return Ok(None),
            Err(agent::NoKeys::Refused) => {
                eprintln!(
                    "warning: the unlock session refused this process (another rs-pass executable?)"
                );
                return Ok(None);
            }
        };
        if !self.path.exists() {
            return Ok(None);
        }
        match self.open_with(&self.path, &kek) {
            Ok(vault) => {
                agent::mark_used(socket);
                Ok(Some((vault, kek, secret_key)))
            }
            Err(e) if is_wrong_key(&e) => {
                eprintln!(
                    "warning: the unlock session does not open this vault (another account, or rekeyed)"
                );
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Vault file `path` of the unlocked account (`kek`), behind the same rollback guard. A
    /// vault that syncs nowhere purges expired trash here; others after a sync round.
    pub(crate) fn open_with(&self, path: &Path, kek: &Kek) -> anyhow::Result<Vault> {
        let mut vault = self.open_guarded(path, kek)?;
        if !vault.syncs()? {
            crate::commands::trash::purge_expired(&mut vault);
        }
        Ok(vault)
    }

    /// Apply the same rollback guard while inspecting other files in the profile.
    pub(crate) fn open_guarded(&self, path: &Path, kek: &Kek) -> anyhow::Result<Vault> {
        crate::diagnose::unlocking(|| {
            let mut vault = Vault::unlock_with_key(path, kek)?;
            self.guard_rollback(&mut vault).context(
                "if you restored an older vault file on purpose, rerun with \
                 --accept-rollback, then `rs-pass sync` to pull newer changes back from \
                 the sync folder",
            )?;
            Ok(vault)
        })
    }

    pub(crate) fn guard_rollback(&self, vault: &mut Vault) -> rs_pass_vault::Result<()> {
        if let Some(store) = &self.store {
            vault.guard_rollback(Box::new(store.clone()), self.accept_rollback)?;
        }
        Ok(())
    }

    /// Master password, Secret Key (--secret-key-file, else keystore, else asked) and checked
    /// KEK of the --vault vault: one Argon2id run. A prompted key is stored once it unlocks.
    pub(crate) fn credentials(&mut self) -> anyhow::Result<(SecretString, SecretKey, Kek)> {
        crate::diagnose::unlocking(|| self.ask_credentials(true))
    }

    /// Do not persist a prompted key before checking every file for rollback.
    pub(crate) fn rekey_credentials(&mut self) -> anyhow::Result<(SecretString, SecretKey, Kek)> {
        crate::diagnose::unlocking(|| self.ask_credentials(false))
    }

    fn ask_credentials(
        &mut self,
        remember: bool,
    ) -> anyhow::Result<(SecretString, SecretKey, Kek)> {
        if !self.path.exists() {
            anyhow::bail!(self.missing_vault());
        }
        if self.yubikey {
            let password = self.password("Master password")?;
            eprintln!("Connect your YubiKey and touch it when it flashes.");
            let (secret_key, kek) = self.hardware_store()?.recover(&password)?;
            return Ok((password, secret_key, kek));
        }
        let vault_id = Vault::peek_id(&self.path)?;
        let password = self.password("Master password")?;
        if self.secret_key_file.is_none()
            && let Some((key, kek)) = self.stored_key(vault_id, &password)?
        {
            return Ok((password, key, kek));
        }
        let secret_key = self.asked_secret_key()?;
        let kek = Vault::unlock_key(&self.path, &password, &secret_key)?;
        if remember && self.secret_key_file.is_none() {
            self.remember_key(vault_id, &secret_key);
        }
        Ok((password, secret_key, kek))
    }

    pub(crate) fn hardware_store(&self) -> anyhow::Result<rs_pass_vault::yubikey::EnrollmentStore> {
        let data_dir = rs_pass_vault::default_data_dir().context(NO_HOME)?;
        Ok(rs_pass_vault::yubikey::EnrollmentStore::new(
            &data_dir, &self.path,
        ))
    }

    fn missing_vault(&self) -> String {
        let path = self.path.display();
        match &self.wanted {
            Wanted::Default => format!("no vault at {path}; run `rs-pass init` or pass --vault"),
            Wanted::Path => format!("no vault file at {path}"),
            Wanted::Name { name, data_dir } => format!(
                "no vault file at {path} and no vault named {name:?} in {} (`rs-pass vault list`)",
                data_dir.display()
            ),
        }
    }

    /// Only a missing profile entry can trigger a verified legacy lookup.
    fn stored_key(
        &self,
        vault_id: VaultId,
        password: &SecretString,
    ) -> anyhow::Result<Option<(SecretKey, Kek)>> {
        let Some(store) = &self.store else {
            return Ok(None);
        };
        let stored = match store.load(vault_id) {
            Ok(Some(key)) => {
                let kek = Vault::unlock_key(&self.path, password, &key)?;
                Some((key, kek))
            }
            Ok(None) => store.0.unlock_stored(&self.path, password)?,
            Err(e) => {
                eprintln!("warning: {e}");
                None
            }
        };
        if stored.is_some() && !self.input.is_terminal() {
            eprintln!(
                "warning: Secret Key taken from the keystore; the next stdin line is not read"
            );
        }
        Ok(stored)
    }

    /// Secret Key from `--secret-key-file`, else asked (no keystore).
    pub(crate) fn asked_secret_key(&mut self) -> anyhow::Result<SecretKey> {
        if let Some(file) = &self.secret_key_file {
            return read_key_file(file);
        }
        let text = self
            .input
            .secret("Secret Key")?
            .context("Secret Key is empty")?;
        SecretKey::parse(&text).context("Secret Key")
    }

    /// Delete `vault` from this device with its stored Secret Key and rollback head.
    pub(crate) fn delete(&self, vault: Vault, data_dir: &Path) -> anyhow::Result<()> {
        let keys = self.store.as_ref().map(|s| s as &dyn SecretKeyStore);
        Ok(vault.delete_local(data_dir, keys)?)
    }

    /// Best effort: a device without a keystore keeps prompting. Never with
    /// `--secret-key-file`.
    pub(crate) fn remember_key(&self, vault: VaultId, key: &SecretKey) {
        if self.secret_key_file.is_some() {
            return;
        }
        if let Some(Err(e)) = self.store.as_ref().map(|store| store.save(vault, key)) {
            eprintln!("warning: Secret Key not stored on this device: {e}");
        }
    }
}

fn key_store() -> Option<KeyStore> {
    if let Ok(keyring) = OsKeyring::new() {
        return Some(KeyStore(Arc::new(keyring)));
    }
    Some(KeyStore(Arc::new(FileSecretKeyStore::new(
        rs_pass_vault::default_key_dir()?,
    ))))
}

fn is_wrong_key(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<rs_pass_vault::Error>(),
        Some(rs_pass_vault::Error::Unlock)
    )
}

/// `--secret-key-file`: owner-only file holding the Secret Key line of the Emergency Kit.
fn read_key_file(path: &Path) -> anyhow::Result<SecretKey> {
    let shown = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("cannot read {shown}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            anyhow::bail!("Secret Key file {shown} is readable by others; run `chmod 600 {shown}`");
        }
    }
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?,
    );
    SecretKey::parse(&text).with_context(|| format!("Secret Key file {shown}"))
}

/// What `--vault` was, for the error when no vault file matched.
#[derive(Debug)]
enum Wanted {
    /// Not given: the data dir's default vault.
    Default,
    /// A path with a directory part, or no data dir to look names up in.
    Path,
    /// One path component: also looked up as a vault name or id prefix in `data_dir`.
    Name { name: String, data_dir: PathBuf },
}

/// `--vault`: an existing file, else (one path component) the name or id prefix of a vault in
/// the data dir, else a path to create (`init`).
fn resolve(given: PathBuf) -> anyhow::Result<(PathBuf, Wanted)> {
    if given.exists() || given.components().count() != 1 {
        return Ok((given, Wanted::Path));
    }
    let Some(data_dir) = rs_pass_vault::default_data_dir() else {
        return Ok((given, Wanted::Path));
    };
    let name = given.to_string_lossy().into_owned();
    match rs_pass_vault::find_vault_in(&data_dir, &name) {
        Ok(Some(found)) => Ok((found.path, Wanted::Path)),
        Ok(None) => Ok((given, Wanted::Name { name, data_dir })),
        Err(rs_pass_vault::Error::AmbiguousVault { name, ids }) => {
            let ids: Vec<String> = ids.iter().map(ToString::to_string).collect();
            anyhow::bail!(
                "{} vaults are named {name:?} ({}); use --vault <id prefix> (see `rs-pass vault list`)",
                ids.len(),
                ids.join(", ")
            )
        }
        Err(e) => Err(e.into()),
    }
}

pub(crate) const NO_HOME: &str = "no home directory; pass --vault";

#[cfg(test)]
mod rekey_tests {
    use super::*;

    #[test]
    fn rollback_in_personal_or_work_stops_before_delivery_until_accepted() -> anyhow::Result<()> {
        for personal_stale in [true, false] {
            let dir = tempfile::tempdir()?;
            let password = SecretString::from("fixture");
            let path = dir.path().join("vault.rspass");
            let (personal, kit) = Vault::create_for_tests(&path, &password)?;
            let work = personal.create_vault(personal.kek(), dir.path(), "Work")?;
            let paths = rs_pass_vault::account_vaults(dir.path(), &personal, &path)?;
            let store = KeyStore(Arc::new(FileSecretKeyStore::new(dir.path().join("keys"))));
            let ids = [personal.id(), work.id()];
            for id in ids {
                store.save(id, &kit.secret_key)?;
            }
            store.save_head(
                if personal_stale {
                    personal.id()
                } else {
                    work.id()
                },
                Hlc::new(1, 0),
            )?;
            drop((personal, work));
            let mut ctx = Context::new(Some(path), true, true, None, false)?;
            ctx.store = Some(store.clone());
            let refused = Vault::rekey_guarded(
                &paths,
                &password,
                &kit.secret_key,
                None,
                |v| ctx.guard_rollback(v),
                Vault::sync_now,
                |_| panic!("delivered before rollback check"),
            );
            assert!(matches!(
                refused,
                Err(rs_pass_vault::Error::Rollback { .. })
            ));
            for (file, id) in paths.iter().zip(ids) {
                let key = store.load(id)?.context("original key")?;
                assert_eq!(Vault::unlock(file, &password, &key)?.id(), id);
            }
            ctx.accept_rollback();
            let done = Vault::rekey_guarded(
                &paths,
                &password,
                &kit.secret_key,
                None,
                |v| ctx.guard_rollback(v),
                Vault::sync_now,
                |_| Ok(()),
            )?;
            assert_eq!(done.rekeyed, paths);
            for file in &paths {
                Vault::unlock(file, &password, &done.kit.secret_key)?;
            }
        }
        Ok(())
    }
}
