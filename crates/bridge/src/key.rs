//! Shared host key: `<data_dir>/bridge.key`, 32 random bytes readable only by the user.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result};

const KEY_LEN: usize = 32;
const PROOF_CONTEXT: &[u8] = b"rs-pass bridge v1";
const DESKTOP_PROOF_CONTEXT: &[u8] = b"rs-pass bridge v1 desktop";

/// Key file location inside the per-user data dir.
#[must_use]
pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("bridge.key")
}

/// Key proving the native host may talk to the desktop.
pub struct BridgeKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for BridgeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeKey(..)")
    }
}

impl BridgeKey {
    /// Loads the key, creating it (file 0600, missing parent dirs 0700) when absent.
    ///
    /// # Errors
    /// I/O failure, RNG failure, or an existing file that is not a key.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match Self::load(path) {
            Err(Error::Io(e)) if e.kind() == ErrorKind::NotFound => {}
            other => return other,
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        getrandom::fill(key.as_mut()).map_err(|_| Error::Rng)?;
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }
        match create_private_file(path) {
            Ok(mut file) => {
                file.write_all(key.as_ref())?;
                file.sync_all()?;
                Ok(Self(key))
            }
            // Lost a creation race: use the winner's key.
            Err(e) if e.kind() == ErrorKind::AlreadyExists => Self::load(path),
            Err(e) => Err(e.into()),
        }
    }

    /// Loads an existing key.
    ///
    /// # Errors
    /// I/O failure (`NotFound` before the desktop first ran) or a file that is not 32 bytes.
    pub fn load(path: &Path) -> Result<Self> {
        let mut file = File::open(path)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        file.read_exact(key.as_mut()).map_err(|e| match e.kind() {
            ErrorKind::UnexpectedEof => Error::InvalidKey,
            _ => e.into(),
        })?;
        if file.read(&mut [0u8; 1])? != 0 {
            return Err(Error::InvalidKey);
        }
        Ok(Self(key))
    }

    /// Host proof: `HMAC-SHA256(key, "rs-pass bridge v1" ‖ nonce)`.
    #[must_use]
    pub fn proof(&self, nonce: &[u8; 32]) -> [u8; 32] {
        self.mac(PROOF_CONTEXT, &[nonce])
            .finalize()
            .into_bytes()
            .into()
    }

    /// Constant-time check of a host's proof.
    #[must_use]
    pub fn verify(&self, nonce: &[u8; 32], proof: &[u8]) -> bool {
        self.mac(PROOF_CONTEXT, &[nonce])
            .verify_slice(proof)
            .is_ok()
    }

    /// Desktop proof, so the host never talks to a socket squatter:
    /// `HMAC-SHA256(key, "rs-pass bridge v1 desktop" ‖ challenge ‖ host_nonce)`.
    #[must_use]
    pub fn desktop_proof(&self, challenge: &[u8; 32], host_nonce: &[u8; 32]) -> [u8; 32] {
        self.mac(DESKTOP_PROOF_CONTEXT, &[challenge, host_nonce])
            .finalize()
            .into_bytes()
            .into()
    }

    /// Constant-time check of the desktop's proof.
    #[must_use]
    pub fn verify_desktop(
        &self,
        challenge: &[u8; 32],
        host_nonce: &[u8; 32],
        proof: &[u8],
    ) -> bool {
        self.mac(DESKTOP_PROOF_CONTEXT, &[challenge, host_nonce])
            .verify_slice(proof)
            .is_ok()
    }

    fn mac(&self, context: &[u8], parts: &[&[u8; 32]]) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.0.as_ref())
            .expect("HMAC accepts keys of any length");
        mac.update(context);
        for part in parts {
            mac.update(*part);
        }
        mac
    }

    #[cfg(test)]
    pub(crate) fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_or_create_persists_one_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = key_path(&dir.path().join("data"));
        let nonce = [7u8; 32];
        let created = BridgeKey::load_or_create(&path)?;
        let loaded = BridgeKey::load(&path)?;
        assert_eq!(created.proof(&nonce), loaded.proof(&nonce));
        assert_eq!(fs::read(&path)?.len(), KEY_LEN);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
            let data_dir = fs::metadata(dir.path().join("data"))?;
            assert_eq!(data_dir.permissions().mode() & 0o777, 0o700);
        }
        Ok(())
    }

    #[test]
    fn load_rejects_wrong_length() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = key_path(dir.path());
        fs::write(&path, [1u8; 31])?;
        assert!(matches!(BridgeKey::load(&path), Err(Error::InvalidKey)));
        fs::write(&path, [1u8; 33])?;
        assert!(matches!(
            BridgeKey::load_or_create(&path),
            Err(Error::InvalidKey)
        ));
        Ok(())
    }

    #[test]
    fn load_missing_is_not_found() {
        let err = BridgeKey::load(Path::new("/nonexistent/rs-pass/bridge.key")).unwrap_err();
        assert!(matches!(err, Error::Io(e) if e.kind() == ErrorKind::NotFound));
    }

    #[test]
    fn verify_accepts_own_proof_only() {
        let key = BridgeKey::from_bytes([1; 32]);
        let other = BridgeKey::from_bytes([2; 32]);
        let nonce = [9; 32];
        assert!(key.verify(&nonce, &key.proof(&nonce)));
        assert!(!key.verify(&nonce, &other.proof(&nonce)));
        assert!(!key.verify(&[8; 32], &key.proof(&nonce)));
        assert!(!key.verify(&nonce, &key.proof(&nonce)[..31]));
    }

    #[test]
    fn debug_hides_key() {
        assert_eq!(
            format!("{:?}", BridgeKey::from_bytes([0xAB; 32])),
            "BridgeKey(..)"
        );
    }
}
