//! ansible-vault import against files written by ansible-core (`fixtures/ansible/README.md`).

mod diagnostics;
mod inline;

use proptest::prelude::*;
use rs_pass_devsecrets::{Error, Result, ansible_vault_decrypt};
use secrecy::SecretString;

const PLAIN: &[u8] = include_bytes!("../fixtures/ansible/plain.yaml");
const V11: &[u8] = include_bytes!("../fixtures/ansible/vault-1.1.yaml");
const V12: &[u8] = include_bytes!("../fixtures/ansible/vault-1.2.yaml");

fn password() -> SecretString {
    SecretString::from("fixture-password-1")
}

#[test]
fn ansible_1_1_and_1_2_decrypt_to_the_original() -> Result<()> {
    assert_eq!(ansible_vault_decrypt(V11, &password())?.as_slice(), PLAIN);
    assert_eq!(ansible_vault_decrypt(V12, &password())?.as_slice(), PLAIN);
    Ok(())
}

#[test]
fn ansible_wrong_password_is_integrity_error() {
    let wrong = SecretString::from("not-the-password");
    assert!(matches!(
        ansible_vault_decrypt(V11, &wrong),
        Err(Error::Integrity)
    ));
}

#[test]
fn ansible_tampered_ciphertext_is_integrity_error() {
    // The last hex digit belongs to the ciphertext field; flip it (still valid hex).
    let mut bytes = V11.to_vec();
    let pos = bytes
        .iter()
        .rposition(u8::is_ascii_hexdigit)
        .unwrap_or_default();
    if let Some(b) = bytes.get_mut(pos) {
        *b = if *b == b'0' { b'1' } else { b'0' };
    }
    assert!(matches!(
        ansible_vault_decrypt(&bytes, &password()),
        Err(Error::Integrity)
    ));
}

#[test]
fn ansible_truncated_or_garbage_is_parse_error() {
    let truncated = V11.get(..V11.len() / 2).unwrap_or_default();
    assert!(matches!(
        ansible_vault_decrypt(truncated, &password()),
        Err(Error::Parse { .. })
    ));
    assert!(matches!(
        ansible_vault_decrypt(b"hello", &password()),
        Err(Error::Parse { .. })
    ));
    assert!(matches!(
        ansible_vault_decrypt(b"$ANSIBLE_VAULT;1.0;AES\n00\n", &password()),
        Err(Error::Parse { .. })
    ));
}

proptest! {
    #[test]
    fn ansible_random_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut input = b"$ANSIBLE_VAULT;1.1;AES256\n".to_vec();
        input.extend_from_slice(&bytes);
        let _ = ansible_vault_decrypt(&input, &password());
        let _ = ansible_vault_decrypt(&bytes, &password());
    }
}
