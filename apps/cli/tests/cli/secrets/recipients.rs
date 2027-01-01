use predicates::str::contains;

use crate::{Vault, bare};

use super::write;

#[test]
fn rotation_replacement_uses_only_explicit_users_and_the_selected_vault() {
    let owner = Vault::init();
    let previous = Vault::init();
    let replacement = Vault::init();
    let previous_key = previous.out(&["secrets", "pubkey"], &[]);
    let replacement_key = replacement.out(&["secrets", "pubkey"], &[]);
    let plain = "{\"token\":\"private-value\",\"ref\":\"rs-pass://-/missing/password\"}";
    let file = write(&owner, "recipient.json", plain);
    owner.out(
        &[
            "secrets",
            "encrypt",
            &file,
            "--recipient",
            previous_key.trim(),
            "--in-place",
        ],
        &[],
    );
    let before: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).expect("source")).expect("JSON");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &previous.out(&["secrets", "decrypt", &file], &[])
        )
        .expect("JSON"),
        serde_json::from_str::<serde_json::Value>(plain).expect("JSON")
    );
    owner.out(
        &[
            "secrets",
            "rotate",
            &file,
            "--replace-recipients",
            "--recipient",
            replacement_key.trim(),
        ],
        &[],
    );
    let after: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).expect("rotated")).expect("JSON");
    assert_ne!(before["token"], after["token"]);
    assert_eq!(before["ref"], after["ref"]);
    previous
        .cmd(&["secrets", "decrypt", &file], &[])
        .assert()
        .failure();
    for vault in [&owner, &replacement] {
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &vault.out(&["secrets", "decrypt", &file], &[])
            )
            .expect("JSON"),
            serde_json::from_str::<serde_json::Value>(plain).expect("JSON")
        );
    }
    owner.out(
        &[
            "secrets",
            "rotate",
            &file,
            "--replace-recipients",
            "--no-vault",
            "--recipient",
            replacement_key.trim(),
        ],
        &[],
    );
    owner
        .cmd(&["secrets", "decrypt", &file], &[])
        .assert()
        .failure();
    replacement.out(&["secrets", "rotate", &file], &[]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(
            &replacement.out(&["secrets", "decrypt", &file], &[])
        )
        .expect("JSON"),
        serde_json::from_str::<serde_json::Value>(plain).expect("JSON")
    );
}

#[test]
fn invalid_replacement_rosters_never_read_or_replace_the_source() {
    let vault = Vault::init();
    let file = write(&vault, "protected.env", "TOKEN=private-value\n");
    vault.out(&["secrets", "encrypt", &file, "--in-place"], &[]);
    let before = std::fs::read(&file).expect("source");
    for path in [&file, "missing-source.env"] {
        vault
            .cmd(
                &[
                    "secrets",
                    "rotate",
                    path,
                    "--replace-recipients",
                    "--recipient",
                    "untrusted-invalid-key",
                ],
                &[],
            )
            .assert()
            .failure()
            .stderr(contains("invalid --recipient public key"));
        vault
            .cmd(
                &[
                    "secrets",
                    "rotate",
                    path,
                    "--replace-recipients",
                    "--no-vault",
                ],
                &[],
            )
            .assert()
            .failure()
            .stderr(contains("no recipient: drop --no-vault or add --recipient"));
    }
    assert_eq!(std::fs::read(&file).expect("unchanged source"), before);
    for options in [vec!["--no-vault"], vec!["--recipient", "invalid"]] {
        bare()
            .args(["secrets", "rotate", &file])
            .args(options)
            .assert()
            .failure()
            .stderr(contains("--replace-recipients"));
    }
    assert_eq!(std::fs::read(&file).expect("unchanged source"), before);
}
