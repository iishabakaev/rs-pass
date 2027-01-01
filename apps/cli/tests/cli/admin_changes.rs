use predicates::prelude::*;

#[test]
fn existing_approval_keeps_prior_file_and_creates_no_service_credential() {
    let vault = crate::Vault::init();
    let approval = vault.dir.path().join("approval");
    let token = vault.dir.path().join("token");
    std::fs::write(&approval, b"prior approval").expect("write fixture");

    vault
        .cmd(
            &[
                "vault",
                "admin",
                "--output",
                approval.to_str().expect("approval path"),
                "create-service",
                "--name",
                "CI fixture",
                "--token-file",
                token.to_str().expect("token path"),
            ],
            &[],
        )
        .assert()
        .failure()
        .stderr(predicate::str::contains("output already exists"));
    assert_eq!(
        std::fs::read(&approval).expect("read fixture"),
        b"prior approval"
    );
    assert!(!token.exists());
}
