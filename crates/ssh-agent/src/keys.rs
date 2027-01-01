//! `ssh_key` items as agent identities.

use rs_pass_model::{Item, ItemId, ItemKind};
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{Algorithm, HashAlg, Kdf, LineEnding, PrivateKey, PublicKey};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    #[error("vault is locked")]
    Locked,
    #[error("no such key")]
    NotFound,
    /// RSA, DSA or another algorithm the agent does not sign with.
    #[error("key algorithm {0} is not supported by the agent")]
    Unsupported(String),
    /// Not an OpenSSH key, or private and public part disagree.
    #[error("malformed SSH key")]
    Malformed,
    #[error("wrong or missing key passphrase")]
    Passphrase,
    #[error("OS random generator failed")]
    Rng,
}

/// Public view of one `ssh_key` item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub item: ItemId,
    pub title: String,
    pub public: PublicKey,
    /// Host patterns (`*`, `?` wildcards); empty = any host.
    pub hosts: Vec<String>,
}

impl KeyEntry {
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.public.fingerprint(HashAlg::Sha256).to_string()
    }
}

/// Source of keys, implemented over a vault by the CLI and the desktop app.
pub trait Keys: Send + Sync + 'static {
    /// Keys to offer. CLI: empty while locked; desktop: may list from the index tier.
    /// Called on a blocking thread.
    fn list(&self) -> Vec<KeyEntry>;
    /// Decrypted private key, loaded per signature and dropped after. Called on a blocking
    /// thread, so it may wait (e.g. for the user to unlock).
    ///
    /// # Errors
    /// [`KeyError::Locked`] while locked; other [`KeyError`]s for bad key data.
    fn private_key(&self, item: ItemId) -> Result<PrivateKey, KeyError>;
    /// `ssh-add -x`: lock (CLI drops the unlocked vault). Unlock happens in the app, never
    /// through the agent protocol.
    fn lock(&self) {}
}

/// Only Ed25519 and ECDSA are available for agent listing and signing.
#[must_use]
pub fn supported(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::Ecdsa { .. })
}

/// Agent identity from index-tier fields (no decryption): OpenSSH public key text and hosts.
///
/// # Errors
/// [`KeyError::Malformed`] for an unparseable key, [`KeyError::Unsupported`] for RSA/DSA.
pub fn entry_from_public(
    item: ItemId,
    title: &str,
    public_key: &str,
    hosts: &[String],
) -> Result<KeyEntry, KeyError> {
    let public = PublicKey::from_openssh(public_key.trim()).map_err(|_| KeyError::Malformed)?;
    if !supported(&public.algorithm()) {
        return Err(KeyError::Unsupported(public.algorithm().to_string()));
    }
    Ok(KeyEntry {
        item,
        title: title.to_owned(),
        public,
        hosts: hosts.to_vec(),
    })
}

/// Agent identity of an item: `Ok(None)` for other item kinds.
///
/// # Errors
/// [`KeyError::Malformed`] for an unparseable public key, [`KeyError::Unsupported`] for
/// RSA/DSA keys (caller warns and skips).
pub fn entry_for(item: &Item) -> Result<Option<KeyEntry>, KeyError> {
    let ItemKind::SshKey(key) = &item.kind else {
        return Ok(None);
    };
    entry_from_public(item.id, &item.title, &key.public_key, &key.hosts).map(Some)
}

/// bcrypt-pbkdf rounds limit for encrypted keys (`ssh-keygen` default 16). The key file picks
/// its own count; an imported key with billions of rounds would hang every signature.
const MAX_BCRYPT_ROUNDS: u32 = 1024;

fn kdf_within_cap(kdf: &Kdf) -> bool {
    !matches!(kdf, Kdf::Bcrypt { rounds, .. } if *rounds > MAX_BCRYPT_ROUNDS)
}

/// Private key of an `ssh_key` item (OpenSSH format, passphrase applied).
///
/// # Errors
/// [`KeyError::Malformed`], [`KeyError::Passphrase`], [`KeyError::Unsupported`].
pub fn private_key_for(item: &Item) -> Result<PrivateKey, KeyError> {
    let ItemKind::SshKey(key) = &item.kind else {
        return Err(KeyError::NotFound);
    };
    let parsed =
        PrivateKey::from_openssh(key.private_key.expose()).map_err(|_| KeyError::Malformed)?;
    let private = if parsed.is_encrypted() {
        if !kdf_within_cap(parsed.kdf()) {
            return Err(KeyError::Malformed);
        }
        let passphrase = key.passphrase.as_ref().ok_or(KeyError::Passphrase)?;
        parsed
            .decrypt(passphrase.expose())
            .map_err(|_| KeyError::Passphrase)?
    } else {
        parsed
    };
    if !supported(&private.algorithm()) {
        return Err(KeyError::Unsupported(private.algorithm().to_string()));
    }
    let public = PublicKey::from_openssh(key.public_key.trim()).map_err(|_| KeyError::Malformed)?;
    if private.public_key().key_data() != public.key_data() {
        return Err(KeyError::Malformed);
    }
    Ok(private)
}

/// New Ed25519 key in OpenSSH format. `Debug` omits the private key.
pub struct GeneratedKey {
    pub private_openssh: Zeroizing<String>,
    pub public_openssh: String,
    pub fingerprint: String,
}

impl std::fmt::Debug for GeneratedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKey")
            .field("public_openssh", &self.public_openssh)
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// # Errors
/// [`KeyError::Rng`] if the OS generator fails.
pub fn generate_ed25519(comment: &str) -> Result<GeneratedKey, KeyError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| KeyError::Rng)?;
    let keypair = KeypairData::from(Ed25519Keypair::from_seed(&seed));
    let private = PrivateKey::new(keypair, comment).map_err(|_| KeyError::Malformed)?;
    let public = private.public_key();
    Ok(GeneratedKey {
        private_openssh: private
            .to_openssh(LineEnding::LF)
            .map_err(|_| KeyError::Malformed)?,
        public_openssh: public.to_openssh().map_err(|_| KeyError::Malformed)?,
        fingerprint: public.fingerprint(HashAlg::Sha256).to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_key_debug_omits_private_key() -> Result<(), KeyError> {
        let key = generate_ed25519("test")?;
        let debug = format!("{key:?}");
        assert!(!debug.contains("PRIVATE KEY"), "{debug}");
        assert!(!debug.contains(key.private_openssh.as_str()));
        assert!(debug.contains(&key.fingerprint));
        Ok(())
    }
}
