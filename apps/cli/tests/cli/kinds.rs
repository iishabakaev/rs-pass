use predicates::prelude::*;

use crate::Vault;

#[test]
fn card_secrets_come_from_stdin_and_plain_fields_from_set() {
    let vault = Vault::init();
    let add = [
        "add",
        "card",
        "--title",
        "Visa",
        "--set",
        "holder=Jane Doe",
        "--set",
        "expiry=01/2030",
    ];
    // Secret prompt order: number, cvv, pin, notes.
    vault
        .cmd(&add, &["4111 1111 1111 1234", "123"])
        .assert()
        .success();
    assert_eq!(vault.out(&["get", "Visa", "--field", "cvv"], &[]), "123\n");
    let shown = vault.out(&["get", "Visa"], &[]);
    assert!(shown.contains("Jane Doe") && !shown.contains("1234"));
    let revealed = vault.out(&["get", "Visa", "--reveal"], &[]);
    assert!(revealed.contains("4111 1111 1111 1234"));
}

#[test]
fn secret_field_in_set_is_rejected() {
    let vault = Vault::init();
    vault
        .cmd(
            &["add", "login", "--title", "X", "--set", "password=leak"],
            &[],
        )
        .assert()
        .code(2)
        .stderr(predicate::str::contains("leak").not());
}

#[test]
fn field_of_other_kind_is_rejected() {
    let vault = Vault::init();
    vault
        .cmd(
            &["add", "note", "--title", "N", "--username", "u"],
            &["body"],
        )
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no field"));
}

#[test]
fn every_kind_can_be_added_and_listed_by_kind() {
    let vault = Vault::init();
    let cases: [(&str, &[&str], &[&str]); 9] = [
        (
            "identity",
            &["--set", "first_name=Jane", "--set", "city=Oslo"],
            &[],
        ),
        (
            "ssh_key",
            &["--set", "public_key=ssh-ed25519 AAAA"],
            &["single-line-key"],
        ),
        (
            "age_key",
            &["--set", "recipient=age1xyz"],
            &["AGE-SECRET-KEY-1ABC"],
        ),
        (
            "openbao_credential",
            &["--set", "address=https://bao.example"],
            &["s.token"],
        ),
        (
            "id_document",
            &["--set", "kind=passport", "--set", "issuer=City"],
            &["DOC-1234"],
        ),
        ("note", &[], &["markdown body"]),
        (
            "bank_account",
            &["--set", "holder=Jane"],
            &["DE89370400440532013000", "123", "321"],
        ),
        (
            "software_license",
            &["--set", "product=Editor"],
            &["test-activation-key"],
        ),
        (
            "crypto_wallet",
            &["--set", "address=test-address"],
            &["test recovery phrase", "test-pw"],
        ),
    ];
    for (kind, flags, secrets) in cases {
        let mut args = vec!["add", kind, "--title", kind];
        args.extend_from_slice(flags);
        vault.cmd(&args, secrets).assert().success();
        let listed = vault.out(&["list", "--kind", kind, "--json"], &[]);
        let rows: serde_json::Value = serde_json::from_str(&listed).expect("json");
        assert_eq!(
            rows.as_array().map(Vec::len),
            Some(1),
            "only the {kind} item"
        );
        assert_eq!(rows[0]["type"], kind);
    }
    vault.out(&["edit", "id_document", "--set", "expires=2030-01-02"], &[]);
    assert!(
        !vault
            .out(&["get", "id_document", "--json"], &[])
            .contains("DOC-1234")
    );
    assert_eq!(
        vault.out(&["get", "id_document", "--field", "number"], &[]),
        "DOC-1234\n"
    );
    assert_eq!(
        vault.out(&["get", "identity", "--field", "city"], &[]),
        "Oslo\n"
    );
}

#[test]
fn api_credentials_keep_both_secrets_concealed_across_edits() {
    let vault = Vault::init();
    vault.out(
        &[
            "add",
            "api_credential",
            "--title",
            "Build",
            "--set",
            "host=api.example",
        ],
        &["fixture-api-key", "fixture-api-secret"],
    );
    vault.out(
        &[
            "edit",
            "Build",
            "--secret",
            "secret",
            "--set",
            "expires=2030-01-02",
        ],
        &["fixture-replacement"],
    );
    let shown = vault.out(&["get", "Build", "--json"], &[]);
    assert!(shown.contains("api.example") && shown.contains("2030-01-02"));
    assert!(!shown.contains("fixture-"));
    assert_eq!(
        vault.out(&["get", "Build", "--field", "key"], &[]),
        "fixture-api-key\n"
    );
    assert_eq!(
        vault.out(&["get", "Build", "--field", "secret"], &[]),
        "fixture-replacement\n"
    );
    assert!(
        vault
            .out(&["list", "--kind", "api-credential"], &[])
            .contains("Build")
    );
}

#[test]
fn wifi_join_qr_writes_a_private_file_only_for_a_shareable_network() {
    let vault = Vault::init();
    let id = vault.out(
        &[
            "add",
            "wifi",
            "--title",
            "Office",
            "--set",
            "ssid=Office;Lab",
            "--set",
            "security=WPA2",
            "--set",
            "hidden=true",
        ],
        &["wifi-fixture-password"],
    );
    let path = vault.dir.path().join("join.svg");
    let output = path.to_str().expect("path");
    assert_eq!(vault.out(&["wifi-qr", "Office", output], &[]), "");
    let svg = std::fs::read_to_string(&path).expect("QR image");
    assert!(svg.contains("<svg") && !svg.contains("wifi-fixture-password"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    vault
        .cmd(&["wifi-qr", "Office", output], &[])
        .assert()
        .failure();
    vault.out(&["edit", "Office", "--set", "security=enterprise"], &[]);
    std::fs::remove_file(&path).expect("remove test output");
    vault
        .cmd(&["wifi-qr", "Office", output], &[])
        .assert()
        .failure();
    assert!(!path.exists());
    vault.out(&["edit", id.trim(), "--set", "security=WPA2"], &[]);
    vault.out(&["rm", id.trim()], &[]);
    vault
        .cmd(&["wifi-qr", id.trim(), output], &[])
        .assert()
        .failure();
    assert!(!path.exists());
}

#[test]
fn multi_line_secret_reads_from_file() {
    let vault = Vault::init();
    let key =
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----";
    let file = vault.dir.path().join("id_ed25519");
    std::fs::write(&file, format!("{key}\n")).expect("key file");
    let from_file = format!("private_key={}", file.display());
    vault
        .cmd(
            &[
                "add",
                "ssh_key",
                "--title",
                "deploy",
                "--from-file",
                &from_file,
            ],
            &[],
        )
        .assert()
        .success();
    assert_eq!(
        vault.out(&["get", "deploy", "--field", "private-key"], &[]),
        format!("{key}\n")
    );
}

#[test]
fn health_lists_weak_passwords() {
    let vault = Vault::init();
    vault.out(&["add", "login", "--title", "Router"], &["abc"]);
    let out = vault.out(&["health", "--json"], &[]);
    let rows: serde_json::Value = serde_json::from_str(&out).expect("json");
    let kinds: Vec<&str> = rows
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|r| r["kind"].as_str())
        .collect();
    assert_eq!(kinds, ["weak"]);
    assert_eq!(rows[0]["title"], "Router");
    let table = vault.out(&["health"], &[]);
    assert!(table.starts_with("KIND"), "{table}");
    assert!(
        table.contains("weak") && table.contains("Router"),
        "{table}"
    );
    assert!(!table.contains("abc"), "{table}");
}

#[test]
fn custom_fields_add_and_remove() {
    let vault = Vault::init();
    vault.out(
        &["add", "note", "--title", "N", "--custom", "PIN:hidden"],
        // Prompt order: body, notes, then custom fields.
        &["body", "", "4321"],
    );
    assert_eq!(vault.out(&["get", "N", "--field", "PIN"], &[]), "4321\n");

    vault.out(
        &[
            "add",
            "login",
            "--title",
            "GitHub",
            "--custom",
            "Server=build-01",
        ],
        &["pw"],
    );
    vault.out(
        &["edit", "GitHub", "--custom", "Recovery code:hidden"],
        &["rc-123"],
    );
    let field = |name: &str| vault.out(&["get", "GitHub", "--field", name], &[]);
    assert_eq!(field("Recovery code"), "rc-123\n");
    assert_eq!(field("server"), "build-01\n");
    // Empty input at the prompt keeps the stored secret.
    vault.out(&["edit", "GitHub", "--custom", "Recovery code"], &[""]);
    assert_eq!(field("Recovery code"), "rc-123\n");
    assert!(!vault.out(&["get", "GitHub"], &[]).contains("rc-123"));

    vault
        .cmd(&["edit", "GitHub", "--custom", "Recovery code=leak"], &[])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("leak").not());
    vault
        .cmd(&["edit", "GitHub", "--custom", "username=x"], &[])
        .assert()
        .code(2);
    vault.out(&["edit", "GitHub", "--remove-custom", "recovery code"], &[]);
    vault
        .cmd(&["get", "GitHub", "--field", "Recovery code"], &[])
        .assert()
        .code(1);
    vault
        .cmd(&["edit", "GitHub", "--remove-custom", "Recovery code"], &[])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("no custom field"));
}
