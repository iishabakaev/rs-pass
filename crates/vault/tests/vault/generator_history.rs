//! Generated values the user used: newest first, deduplicated, capped, clearable, local.

use rs_pass_vault::{Error, GENERATOR_HISTORY_MAX, Result, Vault};
use secrecy::SecretString;

#[test]
fn history_is_newest_first_deduplicated_capped_and_clearable() -> Result<()> {
    let dir = tempfile::tempdir().map_err(|e| Error::KeyStore(e.to_string()))?;
    let path = dir.path().join("v.rspass");
    let password = SecretString::from("pw");
    let (mut v, kit) = Vault::create_for_tests(&path, &password)?;
    assert!(v.generator_history()?.is_empty());
    for i in 0..60 {
        v.remember_generated(&SecretString::from(format!("pw-{i}")))?;
    }
    v.remember_generated(&SecretString::from("pw-30".to_owned()))?;
    v.remember_generated(&SecretString::from(String::new()))?; // ignored
    let values = |v: &Vault| -> Result<Vec<String>> {
        Ok(v.generator_history()?
            .into_iter()
            .map(|e| e.value.expose().to_owned())
            .collect())
    };
    let list = values(&v)?;
    assert_eq!(list.len(), GENERATOR_HISTORY_MAX);
    assert_eq!(list[..2], ["pw-30", "pw-59"]);
    assert_eq!(list.iter().filter(|x| *x == "pw-30").count(), 1);
    drop(v);
    // Survives a restart (sealed in the vault file, under the local key).
    let mut v = Vault::unlock(&path, &password, &kit.secret_key)?;
    assert_eq!(values(&v)?.len(), GENERATOR_HISTORY_MAX);
    v.clear_generator_history()?;
    assert!(v.generator_history()?.is_empty());
    Ok(())
}
