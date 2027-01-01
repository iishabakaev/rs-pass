//! Biometric KEK store through the plugin: Android Keystore + `BiometricPrompt`
//! (`docs/tech/crypto.md` § Mobile device keys).

use rs_pass_crypto::Kek;
use rs_pass_diagnostics::Cause;
use rs_pass_model::VaultId;
use rs_pass_tauri_plugin::{Error, KeyErrorKind, Mobile};

use crate::biometric::{Availability, HardwareKeyStore, Method, StoreError, StoreFailure};

#[derive(Debug)]
pub struct PluginStore(pub Mobile<tauri::Wry>);

fn classify(error: &Error) -> StoreFailure {
    match error {
        Error::Cancelled => StoreError::Cancelled.into(),
        Error::Invalidated => StoreError::Invalidated.into(),
        Error::NotRecognized => StoreError::NotRecognized.into(),
        Error::KeyStore(error) => {
            let kind = match error.kind {
                KeyErrorKind::Cancelled => StoreError::Cancelled,
                KeyErrorKind::Invalidated => StoreError::Invalidated,
                KeyErrorKind::NotRecognized => StoreError::NotRecognized,
                KeyErrorKind::Failed => StoreError::Failed,
            };
            let source = error.source.token();
            error.status.map_or_else(
                || StoreFailure {
                    kind,
                    cause: Some(Cause::named(
                        source,
                        match kind {
                            StoreError::Cancelled => "CANCELLED",
                            StoreError::Invalidated => "INVALIDATED",
                            StoreError::NotRecognized => "NOTRECOGNIZED",
                            StoreError::Failed | StoreError::NeedsSignedApp => "OS",
                        },
                    )),
                },
                |status| kind.with_status(source, status),
            )
        }
        Error::Failed(_) => StoreError::Failed.into(),
    }
}

impl HardwareKeyStore for PluginStore {
    fn method(&self) -> Option<Method> {
        match self.0.biometric_status() {
            Ok(status) if status.face => Some(Method::FaceId),
            _ => Some(Method::Biometrics),
        }
    }

    fn available(&self) -> Availability {
        match self.0.biometric_status() {
            Ok(status) if status.available => Availability::Available,
            _ => Availability::NotSetUp,
        }
    }

    fn store(&self, vault: VaultId, kek: &Kek) -> Result<(), StoreFailure> {
        self.0
            .biometric_store(&vault.to_string(), &kek.to_bytes())
            .map_err(|e| classify(&e))
    }

    fn load(&self, vault: VaultId) -> Result<Kek, StoreFailure> {
        let key = self
            .0
            .biometric_load(&vault.to_string(), "Unlock rs-pass")
            .map_err(|e| classify(&e))?;
        Ok(Kek::from_bytes(&key))
    }

    fn delete(&self, vault: VaultId) -> Result<(), StoreFailure> {
        self.0
            .biometric_delete(&vault.to_string())
            .map_err(|e| classify(&e))
    }
}
