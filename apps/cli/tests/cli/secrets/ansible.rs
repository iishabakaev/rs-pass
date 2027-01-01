use crate::Vault;

const INLINE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/devsecrets/tests/fixtures/ansible/inline.yaml"
);

#[test]
fn inline_ansible_import_encrypts_mixed_yaml_with_default_format() {
    let vault = Vault::init();
    let output = vault.dir.path().join("inline.rs-pass.yaml");
    let path = output.to_str().expect("UTF-8");
    vault.out(
        &["secrets", "import", "ansible-vault", INLINE, "-o", path],
        &["fixture-password-1"],
    );
    let encrypted = std::fs::read_to_string(&output).expect("encrypted file");
    assert!(encrypted.contains("ENC[rsp1,"));
    assert!(!encrypted.contains("visible") && !encrypted.contains("!vault"));
    let decrypted = vault.out(&["secrets", "decrypt", path], &[]);
    assert!(decrypted.contains("credential: \"123\""), "{decrypted}");
    assert!(decrypted.contains("enabled: true"), "{decrypted}");
    assert!(
        decrypted.contains("{{ lookup('env', 'TOKEN') }}"),
        "{decrypted}"
    );
    assert!(decrypted.contains("untagged stays literal"), "{decrypted}");
}

#[test]
fn inline_import_errors_create_no_output() {
    let vault = Vault::init();
    let output = vault.dir.path().join("failed.yaml");
    let path = output.to_str().expect("UTF-8");
    let wrong = vault
        .cmd(
            &["secrets", "import", "ansible-vault", INLINE, "-o", path],
            &["wrong-password"],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("integrity check failed"));
    assert_eq!(wrong.stdout, b"");
    assert!(!output.exists());
    vault
        .cmd(
            &[
                "secrets",
                "import",
                "ansible-vault",
                INLINE,
                "--format",
                "json",
                "-o",
                path,
            ],
            &["fixture-password-1"],
        )
        .assert()
        .failure();
    assert!(!output.exists());
}
