use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;

use anyhow::{Context as _, ensure};
use rs_pass_crypto::{Aad, DataKey, SymmetricKey as _, open, seal, seal_data_key};
use rs_pass_model::VaultId;
use rs_pass_vault::ServiceAccount;
use secrecy::ExposeSecret as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::RotateArgs;

const FILE: &str = "rotation-v1";
const MAX_BYTES: u64 = 128 * 1024;

#[derive(Deserialize, Serialize)]
pub(super) struct Pending {
    pub(super) current: Zeroizing<String>,
    pub(super) replacement: Zeroizing<String>,
}

#[derive(Deserialize, Serialize)]
pub(super) struct State<T = Pending> {
    job: [u8; 32],
    pub(super) operation: u64,
    pub(super) pending: Option<T>,
}

pub(super) struct Journal<'a> {
    directory: &'a Path,
    account: &'a ServiceAccount,
    job: [u8; 32],
    _lock: File,
}

impl<'a> Journal<'a> {
    pub(super) fn open(args: &'a RotateArgs, account: &'a ServiceAccount) -> anyhow::Result<Self> {
        let directory = args.state_dir.as_path();
        let meta = fs::symlink_metadata(directory).context("rotation directory is unavailable")?;
        ensure!(meta.is_dir(), "rotation state must be a directory");
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            ensure!(
                meta.mode().trailing_zeros() >= 6,
                "rotation state directory must be private"
            );
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join("writer.lock"))
            .context("cannot open rotation lock")?;
        lock.try_lock()
            .map_err(|_| anyhow::anyhow!("rotation job is already locked"))?;
        let config = serde_json::to_vec(&(
            args.vault_id.as_bytes(),
            args.item.as_bytes(),
            &args.field,
            &args.adapter,
        ))?;
        Ok(Self {
            directory,
            account,
            job: Sha256::digest(config).into(),
            _lock: lock,
        })
    }

    pub(super) fn read(&self) -> anyhow::Result<State> {
        let path = self.directory.join(FILE);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(State {
                    job: self.job,
                    operation: 0,
                    pending: None,
                });
            }
            Ok(meta) if meta.is_file() && meta.len() <= MAX_BYTES => {}
            _ => anyhow::bail!("rotation recovery state is invalid"),
        }
        let mut bytes = Vec::new();
        File::open(path)?
            .take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        self.decode(&bytes)
            .context("rotation recovery state is invalid or belongs to another job")
    }

    fn decode(&self, bytes: &[u8]) -> Option<State> {
        let (id, bytes) = bytes.split_first_chunk::<16>()?;
        let (size, bytes) = bytes.split_first_chunk::<4>()?;
        let size = usize::try_from(u32::from_be_bytes(*size)).ok()?;
        let (wrapped, cipher) = bytes.split_at_checked(size)?;
        let key = self.account.open_user_data_key(wrapped, id).ok()?;
        let plaintext = open(&key, cipher, &Aad::rotation_job(id)).ok()?;
        let state: State = serde_json::from_slice(plaintext.expose_secret()).ok()?;
        (state.job == self.job).then_some(state)
    }

    pub(super) fn write(&self, operation: u64, pending: Option<&Pending>) -> anyhow::Result<()> {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(128 * 1024));
        let state = State {
            job: self.job,
            operation,
            pending,
        };
        serde_json::to_writer(&mut *plaintext, &state)
            .map_err(|_| anyhow::anyhow!("cannot encode rotation recovery state"))?;
        let id = VaultId::new_random();
        let key = DataKey::generate()?;
        let wrapped = seal_data_key(&self.account.member_key()?.public, &key, id.as_bytes())?;
        let cipher = seal(&key, &plaintext, &Aad::rotation_job(id.as_bytes()))?;
        let mut temporary = tempfile::NamedTempFile::new_in(self.directory)?;
        temporary.write_all(id.as_bytes())?;
        temporary.write_all(&u32::try_from(wrapped.len())?.to_be_bytes())?;
        temporary.write_all(&wrapped)?;
        temporary.write_all(&cipher)?;
        temporary.as_file().sync_all()?;
        // Avoid surfacing an error that retains the staged file.
        temporary
            .persist(self.directory.join(FILE))
            .map_err(|err| err.error)?;
        #[cfg(unix)]
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }
}
