//! Per-profile credentials and the upgrade from a single OS entry per vault.

use std::path::Path;

use rs_pass_crypto::SecretKey;
use rs_pass_model::Hlc;
use rs_pass_vault::{FileSecretKeyStore, Role, SecretKeyStore, Vault, vault_path_in};
use secrecy::SecretString;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Member {
    profile: tempfile::TempDir,
    personal: Vault,
    key: SecretKey,
}

impl Member {
    fn new(password: &SecretString) -> TestResult<Self> {
        let profile = tempfile::tempdir()?;
        let (personal, kit) =
            Vault::create_for_tests(&profile.path().join("vault.rspass"), password)?;
        Ok(Self {
            profile,
            personal,
            key: kit.secret_key,
        })
    }

    fn dir(&self) -> &Path {
        self.profile.path()
    }

    fn share_with(&self, member: &Self) -> TestResult<(Vault, Vault)> {
        let folder = self.dir().join("folder");
        std::fs::create_dir(&folder)?;
        let mut owner = self
            .personal
            .create_vault(self.personal.kek(), self.dir(), "Family")?;
        owner.sync_attach(&folder)?;
        owner.share(member.personal.member_key(), Role::Editor)?;
        owner.sync_now()?;
        let path = vault_path_in(member.dir(), owner.id());
        let joined = member
            .personal
            .join_shared(member.personal.kek(), &folder, &path)?;
        Ok((owner, joined))
    }
}

#[test]
fn file_fallback_keeps_the_existing_profile_layout_and_deletes_only_local_credentials() -> TestResult
{
    let password = SecretString::from("fixture");
    let (a, b) = (Member::new(&password)?, Member::new(&password)?);
    let (owner, joined) = a.share_with(&b)?;
    let id = owner.id();
    let keys = a.dir().join("keys");
    let alice = FileSecretKeyStore::new(keys.clone());
    let bob = FileSecretKeyStore::new(b.dir().join("keys"));
    let head = Hlc::new(7, 1);
    alice.save(id, &a.key)?;
    alice.save_head(id, head)?;
    bob.save(id, &b.key)?;
    bob.save_head(id, Hlc::new(9, 0))?;
    joined.delete_local(b.dir(), Some(&bob))?;
    assert!(bob.load(id)?.is_none() && bob.load_head(id)?.is_none());
    assert!(keys.join(format!("{id}.secret-key")).is_file());
    assert!(keys.join(format!("{id}.head")).is_file());
    assert_eq!(alice.load_head(id)?, Some(head));
    let path = vault_path_in(a.dir(), id);
    let (_, kek) = alice.unlock_stored(&path, &password)?.expect("owner key");
    assert_eq!(Vault::unlock_with_key(&path, &kek)?.id(), id);
    Ok(())
}

#[cfg(feature = "os-keyring")]
mod os {
    use super::*;
    use rs_pass_model::VaultId;
    use rs_pass_vault::{Error, OsKeyring};
    use secrecy::ExposeSecret as _;

    fn legacy(root: &Path, id: VaultId, key: &SecretKey, head: &str) -> TestResult {
        let service = root.join("rs-pass");
        std::fs::create_dir_all(&service)?;
        std::fs::write(service.join(id.to_string()), key.to_text().expose_secret())?;
        std::fs::write(service.join(format!("{id}.head")), head)?;
        Ok(())
    }

    #[test]
    fn only_a_matching_vault_inherits_the_legacy_key_and_rollback_guard() -> TestResult {
        let root = tempfile::tempdir()?;
        // Even the same password and vault id do not identify the account.
        let password = SecretString::from("fixture");
        let (a, b) = (Member::new(&password)?, Member::new(&password)?);
        let (mut owner, joined) = a.share_with(&b)?;
        let id = owner.id();
        let path = vault_path_in(a.dir(), id);
        let alice = OsKeyring::for_tests(root.path(), a.dir())?;
        let bob = OsKeyring::for_tests(root.path(), b.dir())?;
        legacy(root.path(), id, &a.key, "7.1")?;
        assert!(
            bob.unlock_stored(&vault_path_in(b.dir(), id), &password)?
                .is_none()
        );
        assert!(bob.load(id)?.is_none() && bob.load_head(id)?.is_none());
        joined.delete_local(b.dir(), Some(&bob))?;
        assert!(
            alice
                .unlock_stored(&path, &SecretString::from("wrong"))?
                .is_none()
        );
        assert!(alice.load(id)?.is_none() && alice.load_head(id)?.is_none());

        let (_, kek) = alice.unlock_stored(&path, &password)?.expect("legacy key");
        assert_eq!(Vault::unlock_with_key(&path, &kek)?.id(), id);
        #[cfg(unix)]
        let alias = {
            let alias = root.path().join("alias");
            std::os::unix::fs::symlink(a.dir(), &alias)?;
            alias
        };
        #[cfg(not(unix))]
        let alias = a.dir().join(".");
        let reopened = || OsKeyring::for_tests(root.path(), &alias);
        let guard = reopened()?;
        assert!(guard.load(id)?.is_some());
        assert_eq!(guard.load_head(id)?, Some(Hlc::new(7, 1)));
        assert!(matches!(
            owner.guard_rollback(Box::new(guard), false),
            Err(Error::Rollback { .. })
        ));
        owner.guard_rollback(Box::new(reopened()?), true)?;
        assert_eq!(alice.load_head(id)?, Some(Hlc::default()));
        drop(owner);
        alice.forget(id)?;
        assert!(reopened()?.unlock_stored(&path, &password)?.is_none());
        assert!(alice.load(id)?.is_none() && alice.load_head(id)?.is_none());
        // Another local profile with the original file can still upgrade.
        let other = OsKeyring::for_tests(root.path(), &root.path().join("another"))?;
        assert!(other.unlock_stored(&path, &password)?.is_some());
        assert_eq!(other.load_head(id)?, Some(Hlc::new(7, 1)));
        Ok(())
    }

    #[test]
    fn migration_retries_a_failed_head_copy_and_respects_existing_profile_entries() -> TestResult {
        let root = tempfile::tempdir()?;
        let password = SecretString::from("fixture");
        let a = Member::new(&password)?;
        let id = a.personal.id();
        let path = a.dir().join("vault.rspass");
        let keys = OsKeyring::for_tests(root.path(), a.dir())?;
        legacy(root.path(), id, &a.key, "invalid")?;
        assert!(matches!(
            keys.unlock_stored(&path, &password),
            Err(Error::KeyStore(_))
        ));
        assert!(keys.load(id)?.is_none() && keys.load_head(id)?.is_none());
        keys.save_head(id, Hlc::new(9, 2))?;
        legacy(root.path(), id, &a.key, "1.0")?;
        assert!(keys.unlock_stored(&path, &password)?.is_some());
        legacy(root.path(), id, &SecretKey::generate()?, "10.0")?;
        assert!(keys.unlock_stored(&path, &password)?.is_some());
        assert_eq!(keys.load_head(id)?, Some(Hlc::new(9, 2)));
        assert!(matches!(
            keys.unlock_stored(&path, &SecretString::from("wrong")),
            Err(Error::Unlock)
        ));
        Ok(())
    }
}
