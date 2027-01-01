use proptest::prelude::*;
use rs_pass_devsecrets::{Error, Format, Result, ansible_vault_import};
use secrecy::SecretString;
use yaml_rust2::{Yaml, YamlLoader};

use super::{V11, password};

const INLINE: &[u8] = include_bytes!("../../fixtures/ansible/inline.yaml");

fn yaml(bytes: &[u8]) -> Vec<Yaml> {
    YamlLoader::load_from_str(core::str::from_utf8(bytes).expect("UTF-8")).expect("YAML")
}

fn block(text: &str) -> String {
    let mut block = String::new();
    for line in text.lines() {
        block.push_str("  ");
        block.push_str(line);
        block.push('\n');
    }
    block
}

#[test]
fn mixed_inline_values_decrypt_as_strings_without_evaluation() -> Result<()> {
    let plain = ansible_vault_import(INLINE, &password(), Format::Yaml)?;
    let expected = b"plain: visible\nenabled: true\ncount: 7\nnested:\n  credential: '123'\n  lines: \"first\\nsecond\\n\"\nlist:\n  - \"{{ lookup('env', 'TOKEN') }}\"\nbool_string: 'false'\nnull_string: 'null'\nliteral: |\n  $ANSIBLE_VAULT;1.1;AES256\n  untagged stays literal\n";
    assert_eq!(yaml(&plain), yaml(expected));
    assert!(!String::from_utf8_lossy(&plain).contains("!vault"));
    Ok(())
}

#[test]
fn whole_file_import_keeps_existing_format_behavior() -> Result<()> {
    assert_eq!(
        ansible_vault_import(V11, &password(), Format::Binary)?.as_slice(),
        super::PLAIN
    );
    let padded = format!(
        "\u{2003}{}",
        core::str::from_utf8(V11).expect("UTF-8 fixture")
    );
    assert_eq!(
        ansible_vault_import(padded.as_bytes(), &password(), Format::Yaml)?.as_slice(),
        super::PLAIN
    );
    assert!(matches!(
        ansible_vault_import(INLINE, &password(), Format::Json),
        Err(Error::Parse { .. })
    ));
    Ok(())
}

#[test]
fn wrong_password_or_modified_inline_value_fails_integrity() {
    assert!(matches!(
        ansible_vault_import(INLINE, &SecretString::from("wrong"), Format::Yaml),
        Err(Error::Integrity)
    ));
    let mut modified = INLINE.to_vec();
    let position = modified
        .windows(b"literal:".len())
        .position(|text| text == b"literal:")
        .expect("untagged literal");
    let digit = modified
        .get_mut(..position)
        .expect("inline blocks")
        .iter_mut()
        .rfind(|byte| byte.is_ascii_hexdigit())
        .expect("ciphertext");
    *digit = if *digit == b'0' { b'1' } else { b'0' };
    assert!(matches!(
        ansible_vault_import(&modified, &password(), Format::Yaml),
        Err(Error::Integrity)
    ));
}

#[test]
fn inline_import_rejects_unsupported_yaml_without_echoing_content() {
    for invalid in [
        "password: SECRET_MARKER\ncopy: *missing\n",
        "password: !custom SECRET_MARKER\n",
        "password: !vault [SECRET_MARKER]\n",
        "password: !vault {key: SECRET_MARKER}\n",
        "!vault SECRET_MARKER: value\n",
        "password: !vault SECRET_MARKER\n",
        "password: SECRET_MARKER\n",
        "password: !vault |\n  broken\n---\nsecond: SECRET_MARKER\n",
    ] {
        let error = ansible_vault_import(invalid.as_bytes(), &password(), Format::Yaml)
            .expect_err("invalid input");
        assert!(matches!(error, Error::Parse { .. }), "{error}");
        assert!(!error.to_string().contains("SECRET_MARKER"));
    }
}

#[test]
fn inline_import_keeps_yaml_structure_limits() {
    let fixture = String::from_utf8_lossy(INLINE);
    for suffix in [
        "duplicate: one\nduplicate: two\n".to_owned(),
        "true: unsupported-key\n".to_owned(),
        "---\nother: document\n".to_owned(),
        format!("deep: {}0{}\n", "[".repeat(64), "]".repeat(64)),
    ] {
        assert!(matches!(
            ansible_vault_import(
                format!("{fixture}{suffix}").as_bytes(),
                &password(),
                Format::Yaml
            ),
            Err(Error::Parse { .. })
        ));
    }
}

#[test]
fn inline_plaintext_must_be_utf8() {
    let binary = include_str!("../../fixtures/ansible/non-utf8.vault");
    let block = block(binary);
    let error = ansible_vault_import(
        format!("binary: !vault |\n{block}").as_bytes(),
        &password(),
        Format::Yaml,
    )
    .expect_err("binary inline plaintext");
    assert!(matches!(error, Error::Parse { .. }));
    assert!(error.to_string().contains("not UTF-8"));
}

proptest! {
    #[test]
    fn inline_random_input_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = ansible_vault_import(&bytes, &password(), Format::Yaml);
        let text = String::from_utf8_lossy(&bytes);
        let block = block(&text);
        let _ = ansible_vault_import(
            format!("value: !vault |\n{block}").as_bytes(),
            &password(),
            Format::Yaml,
        );
    }
}
