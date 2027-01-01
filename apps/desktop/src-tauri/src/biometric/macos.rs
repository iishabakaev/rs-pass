//! Touch ID: the KEK as a data-protection keychain item whose ACL requires the currently
//! enrolled biometry; this device only, never synced (`docs/tech/crypto.md` § Biometric unlock).

use rs_pass_crypto::Kek;
use rs_pass_model::VaultId;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::base::Error;
use security_framework::passwords::{
    AccessControlOptions, PasswordOptions, delete_generic_password_options, generic_password,
    set_generic_password_options,
};
use zeroize::Zeroizing;

use super::{Availability, HardwareKeyStore, Method, StoreError, StoreFailure};

const SERVICE: &str = "dev.rs-pass.desktop.biometric";
/// Throwaway item written and removed by [`Keychain::available`].
const PROBE: &str = "availability-probe";

// OSStatus values, Security/SecBase.h.
const USER_CANCELED: i32 = -128;
const AUTH_FAILED: i32 = -25293;
const ITEM_NOT_FOUND: i32 = -25300;
const MISSING_ENTITLEMENT: i32 = -34018;

#[derive(Debug)]
pub struct Keychain;

fn query(account: &str) -> PasswordOptions {
    let mut options = PasswordOptions::new_generic_password(SERVICE, account);
    options.use_protected_keychain();
    options.set_access_synchronized(Some(false));
    options
}

fn classify(error: Error) -> StoreFailure {
    let kind = match error.code() {
        USER_CANCELED => StoreError::Cancelled,
        AUTH_FAILED => StoreError::NotRecognized,
        // Also what a biometry-set change leaves: the item no longer matches.
        ITEM_NOT_FOUND => StoreError::Invalidated,
        MISSING_ENTITLEMENT => StoreError::NeedsSignedApp,
        _ => StoreError::Failed,
    };
    kind.with_status("KC", error.code())
}

/// Delete, then add: updating an item with a biometry ACL would prompt.
fn put(account: &str, secret: &[u8]) -> Result<(), StoreFailure> {
    delete(account)?;
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenPasscodeSetThisDeviceOnly),
        AccessControlOptions::BIOMETRY_CURRENT_SET.bits(),
    )
    .map_err(classify)?;
    let mut options = query(account);
    options.set_access_control(access);
    options.set_label("rs-pass biometric unlock");
    set_generic_password_options(secret, options).map_err(classify)
}

fn delete(account: &str) -> Result<(), StoreFailure> {
    match delete_generic_password_options(query(account)) {
        Err(e) if e.code() != ITEM_NOT_FOUND => Err(classify(e)),
        _ => Ok(()),
    }
}

impl HardwareKeyStore for Keychain {
    fn method(&self) -> Option<Method> {
        Some(Method::TouchId)
    }

    /// Adding an item with the biometry ACL does not prompt; it fails without the keychain
    /// entitlement, without enrolled biometry or without a login password.
    fn available(&self) -> Availability {
        let probe = put(PROBE, &[0; 32]);
        let _ = delete(PROBE);
        match probe {
            Ok(()) => Availability::Available,
            Err(e) if e.kind == StoreError::NeedsSignedApp => Availability::NeedsSignedApp,
            Err(_) => Availability::NotSetUp,
        }
    }

    fn store(&self, vault: VaultId, kek: &Kek) -> Result<(), StoreFailure> {
        put(&vault.to_string(), kek.to_bytes().as_slice())
    }

    fn load(&self, vault: VaultId) -> Result<Kek, StoreFailure> {
        let bytes = Zeroizing::new(generic_password(query(&vault.to_string())).map_err(classify)?);
        let mut key = Zeroizing::new([0u8; 32]);
        if bytes.len() != key.len() {
            return Err(StoreError::Invalidated.into());
        }
        key.copy_from_slice(&bytes);
        Ok(Kek::from_bytes(&key))
    }

    fn delete(&self, vault: VaultId) -> Result<(), StoreFailure> {
        delete(&vault.to_string())
    }
}
