//! Windows Hello: the KEK wrapped under a key derived from a Hello signature over a fixed
//! per-vault challenge; the wrapped KEK is a file in the app data dir
//! (`docs/tech/crypto.md` § Biometric unlock).

use std::path::PathBuf;

use rs_pass_crypto::{Aad, Kek, derive_hardware_wrap_key, unwrap_key, wrap_key};
use rs_pass_model::VaultId;
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::core::{Array, HSTRING};
use zeroize::Zeroizing;

use super::{Availability, HardwareKeyStore, Method, StoreError, StoreFailure};

const CHALLENGE: &[u8] = b"rs-pass/v1/biometric/challenge";

#[derive(Debug)]
pub struct Hello {
    dir: PathBuf,
}

impl Hello {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn file(&self, vault: VaultId) -> PathBuf {
        self.dir.join(format!("{vault}.hello"))
    }
}

fn name(vault: VaultId) -> HSTRING {
    HSTRING::from(format!("rs-pass-{vault}"))
}

fn os_error(error: &windows::core::Error) -> StoreFailure {
    StoreError::Failed.with_status("WIN", error.code().0)
}

fn file_error(kind: StoreError, error: &std::io::Error) -> StoreFailure {
    error
        .raw_os_error()
        .map_or_else(|| kind.into(), |status| kind.with_status("IO", status))
}

fn check(status: KeyCredentialStatus) -> Result<(), StoreFailure> {
    let kind = if status == KeyCredentialStatus::Success {
        return Ok(());
    } else if status == KeyCredentialStatus::UserCanceled {
        StoreError::Cancelled
    } else if status == KeyCredentialStatus::NotFound {
        StoreError::Invalidated
    } else if status == KeyCredentialStatus::SecurityDeviceLocked {
        // Hello retries inside its own prompt; locked out after too many misses.
        StoreError::NotRecognized
    } else {
        StoreError::Failed
    };
    Err(kind.with_status("HELLO", status.0))
}

/// RSA PKCS#1 v1.5 signatures are deterministic: the same Hello key yields the same bytes.
fn wrapping_key(
    credential: &KeyCredential,
    vault: VaultId,
) -> Result<rs_pass_crypto::HardwareWrapKey, StoreFailure> {
    let challenge = [CHALLENGE, vault.as_bytes()].concat();
    let buffer = CryptographicBuffer::CreateFromByteArray(&challenge).map_err(|e| os_error(&e))?;
    let signed = credential
        .RequestSignAsync(&buffer)
        .and_then(|op| op.join())
        .map_err(|e| os_error(&e))?;
    check(signed.Status().map_err(|e| os_error(&e))?)?;
    let mut signature = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(
        &signed.Result().map_err(|e| os_error(&e))?,
        &mut signature,
    )
    .map_err(|e| os_error(&e))?;
    let signature = Zeroizing::new(signature.to_vec());
    derive_hardware_wrap_key(&signature).map_err(|_| StoreError::Failed.into())
}

impl HardwareKeyStore for Hello {
    fn method(&self) -> Option<Method> {
        Some(Method::WindowsHello)
    }

    fn available(&self) -> Availability {
        match KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()) {
            Ok(true) => Availability::Available,
            _ => Availability::NotSetUp,
        }
    }

    fn store(&self, vault: VaultId, kek: &Kek) -> Result<(), StoreFailure> {
        let created = KeyCredentialManager::RequestCreateAsync(
            &name(vault),
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .and_then(|op| op.join())
        .map_err(|e| os_error(&e))?;
        check(created.Status().map_err(|e| os_error(&e))?)?;
        let credential = created.Credential().map_err(|e| os_error(&e))?;
        let key = wrapping_key(&credential, vault)?;
        let blob = wrap_key(&key, kek, &Aad::biometric_kek(vault.as_bytes()))
            .map_err(|_| StoreError::Failed)?;
        std::fs::create_dir_all(&self.dir)
            .and_then(|()| std::fs::write(self.file(vault), blob))
            .map_err(|e| file_error(StoreError::Failed, &e))
    }

    fn load(&self, vault: VaultId) -> Result<Kek, StoreFailure> {
        let blob =
            std::fs::read(self.file(vault)).map_err(|e| file_error(StoreError::Invalidated, &e))?;
        let opened = KeyCredentialManager::OpenAsync(&name(vault))
            .and_then(|op| op.join())
            .map_err(|e| os_error(&e))?;
        check(opened.Status().map_err(|e| os_error(&e))?)?;
        let credential = opened.Credential().map_err(|e| os_error(&e))?;
        let key = wrapping_key(&credential, vault)?;
        unwrap_key(&key, &blob, &Aad::biometric_kek(vault.as_bytes()))
            .map_err(|_| StoreError::Invalidated.into())
    }

    fn delete(&self, vault: VaultId) -> Result<(), StoreFailure> {
        // Absent credential or file: nothing to delete.
        let _ = KeyCredentialManager::DeleteAsync(&name(vault)).and_then(|op| op.join());
        match std::fs::remove_file(self.file(vault)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(file_error(StoreError::Failed, &e))
            }
            _ => Ok(()),
        }
    }
}
