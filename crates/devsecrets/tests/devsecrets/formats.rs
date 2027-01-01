//! YAML and TOML adapters through the full encrypt / decrypt cycle.

use proptest::prelude::*;
use rs_pass_crypto::{
    Aad, DataKey, SymmetricKey, UserKeyset, UserPublicKey, VaultKey, open_data_key, unwrap_key,
    wrap_key,
};
use rs_pass_devsecrets::{Error, Format, KeyRing, Recipients, Result, decrypt, encrypt, reencrypt};
use rs_pass_model::VaultId;
use yaml_rust2::{Yaml, YamlLoader};
use zeroize::Zeroizing;

/// One vault key and one user keyset (copy of the ring in `files.rs`).
#[derive(Debug)]
struct Ring {
    vault: VaultId,
    key: VaultKey,
    user: UserKeyset,
}

impl Ring {
    fn new() -> Result<Self> {
        Ok(Self {
            vault: VaultId::new_random(),
            key: VaultKey::generate()?,
            user: UserKeyset::generate()?,
        })
    }
}

impl KeyRing for Ring {
    fn vault_id(&self) -> Option<VaultId> {
        Some(self.vault)
    }

    fn wrap_for_vault(&self, key: &DataKey, file_id: &[u8; 16]) -> Result<(VaultId, u32, Vec<u8>)> {
        let aad = Aad::data_key_vault(self.vault.as_bytes(), file_id);
        Ok((self.vault, 1, wrap_key(&self.key, key, &aad)?))
    }

    fn unwrap_from_vault(
        &self,
        vault: VaultId,
        _epoch: u32,
        blob: &[u8],
        file_id: &[u8; 16],
    ) -> Result<DataKey> {
        Ok(unwrap_key(
            &self.key,
            blob,
            &Aad::data_key_vault(vault.as_bytes(), file_id),
        )?)
    }

    fn user(&self) -> Option<UserPublicKey> {
        self.user.public_key().ok()
    }

    fn open_for_user(&self, blob: &[u8], file_id: &[u8; 16]) -> Result<DataKey> {
        Ok(open_data_key(&self.user, blob, file_id)?)
    }

    fn resolve(&self, reference: &str) -> Result<Zeroizing<String>> {
        Err(Error::Reference(reference.to_owned()))
    }
}

fn vault_only() -> Recipients {
    Recipients {
        vault: true,
        users: Vec::new(),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

const YAML: &str = "\
db:
  host: db.internal
  password: s3cret
  port: 5432
  ratio: 0.25
  tls: true
  replicas:
    - a
    - b
quoted_number: '123'
nothing: ~
";

const TOML: &str = r#"# service config
title = "app"

[db]
# primary database
host = "db.internal" # inline comment
password = "s3cret"
port = 5_432
ratio = 0.25
tls = true
replicas = ["a", "b"]
limits = { burst = 10, name = "x" }

[[users]]
name = "alice"
token = "t1"

[[users]]
name = "bob"
token = "t2"
"#;

fn yaml_value(bytes: &[u8]) -> Result<Yaml> {
    YamlLoader::load_from_str(&text(bytes))
        .ok()
        .and_then(|mut docs| docs.pop())
        .ok_or(Error::Integrity)
}

#[test]
fn yaml_round_trips_types_and_keeps_keys_readable() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(YAML.as_bytes(), Format::Yaml, &vault_only(), &ring)?;
    let shown = text(&enc);
    assert!(
        shown.contains("host: \"ENC[rsp1,") || shown.contains("host: 'ENC[rsp1,"),
        "{shown}"
    );
    assert!(!shown.contains("s3cret") && !shown.contains("5432") && !shown.contains("db.internal"));
    let back = decrypt(&enc, Format::Yaml, &ring, false)?;
    assert_eq!(yaml_value(&back)?, yaml_value(YAML.as_bytes())?);
    // The quoted number stays a string.
    assert_eq!(
        yaml_value(&back)?["quoted_number"],
        Yaml::String("123".to_owned())
    );
    Ok(())
}

#[test]
fn yaml_aliases_tags_and_non_mapping_roots_are_refused() -> Result<()> {
    let ring = Ring::new()?;
    for input in [
        "a: &x [1, 2]\nb: *x\n",
        "a: !vault secret\n",
        "- just\n- a list\n",
        "a: 1\n---\nb: 2\n",
        "? [complex]\n: key\n",
    ] {
        let refused = encrypt(input.as_bytes(), Format::Yaml, &vault_only(), &ring);
        assert!(
            matches!(refused, Err(Error::Parse { .. })),
            "{input:?} → {refused:?}"
        );
    }
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    assert!(
        encrypt(
            format!("a: {deep}\n").as_bytes(),
            Format::Yaml,
            &vault_only(),
            &ring
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn toml_round_trips_byte_for_byte_with_comments() -> Result<()> {
    let ring = Ring::new()?;
    let enc = encrypt(TOML.as_bytes(), Format::Toml, &vault_only(), &ring)?;
    let shown = text(&enc);
    assert!(shown.contains("# primary database") && shown.contains("# inline comment"));
    assert!(shown.contains("host = \"ENC[rsp1,"));
    assert!(!shown.contains("s3cret") && !shown.contains("5_432") && !shown.contains("alice"));
    assert!(
        shown.parse::<toml_edit::DocumentMut>().is_ok(),
        "still valid TOML"
    );
    assert_eq!(text(&decrypt(&enc, Format::Toml, &ring, false)?), TOML);
    Ok(())
}

#[test]
fn toml_datetimes_are_refused() -> Result<()> {
    let ring = Ring::new()?;
    let input = "when = 1979-05-27T07:32:00Z\n";
    assert!(matches!(
        encrypt(input.as_bytes(), Format::Toml, &vault_only(), &ring),
        Err(Error::Unsupported(_))
    ));
    Ok(())
}

/// Swap the ENC tokens of the first two lines that hold one.
fn swap_first_two_tokens(enc: &str) -> String {
    let tokens: Vec<&str> = enc
        .match_indices("ENC[rsp1,")
        .filter_map(|(i, _)| {
            enc.get(i..)
                .and_then(|rest| rest.find(']').and_then(|end| rest.get(..=end)))
        })
        .take(2)
        .collect();
    let [a, b] = tokens.as_slice() else {
        return enc.to_owned();
    };
    enc.replacen(a, "@@A@@", 1)
        .replacen(b, a, 1)
        .replacen("@@A@@", b, 1)
}

fn tamper_cases(enc: &str, removed_line: &str) -> Vec<String> {
    let removed: String = enc
        .lines()
        .filter(|l| !l.trim_start().starts_with(removed_line))
        .fold(String::new(), |mut out, l| {
            out.push_str(l);
            out.push('\n');
            out
        });
    vec![swap_first_two_tokens(enc), removed]
}

#[test]
fn yaml_and_toml_tampering_is_detected() -> Result<()> {
    let ring = Ring::new()?;
    for (format, input, removed) in [
        (Format::Yaml, YAML, "port:"),
        (Format::Toml, TOML, "port ="),
    ] {
        let enc = text(&encrypt(input.as_bytes(), format, &vault_only(), &ring)?);
        for tampered in tamper_cases(&enc, removed) {
            assert_ne!(tampered, enc);
            let result = decrypt(tampered.as_bytes(), format, &ring, false);
            assert!(
                matches!(result, Err(Error::Integrity)),
                "{format:?}: {result:?}"
            );
        }
    }
    // Reordering array elements moves ciphertexts to other indices.
    let enc = text(&encrypt(
        TOML.as_bytes(),
        Format::Toml,
        &vault_only(),
        &ring,
    )?);
    let mut doc: toml_edit::DocumentMut = enc.parse().map_err(|_| Error::Integrity)?;
    if let Some(list) = doc["db"]["replicas"].as_array_mut() {
        let first = list.remove(0);
        list.push(first);
    }
    let reordered = doc.to_string();
    assert!(matches!(
        decrypt(reordered.as_bytes(), Format::Toml, &ring, false),
        Err(Error::Integrity)
    ));
    Ok(())
}

#[test]
fn unchanged_edit_is_byte_identical() -> Result<()> {
    let ring = Ring::new()?;
    for (format, input) in [(Format::Yaml, YAML), (Format::Toml, TOML)] {
        let enc = encrypt(input.as_bytes(), format, &vault_only(), &ring)?;
        let plain = decrypt(&enc, format, &ring, false)?;
        assert_eq!(
            text(&reencrypt(&enc, &plain, format, &ring)?),
            text(&enc),
            "{format:?}"
        );
    }
    Ok(())
}

#[test]
fn toml_edit_changes_only_the_edited_value() -> Result<()> {
    let ring = Ring::new()?;
    let enc = text(&encrypt(
        TOML.as_bytes(),
        Format::Toml,
        &vault_only(),
        &ring,
    )?);
    let edited_plain = TOML.replace("\"s3cret\"", "\"n3w\"");
    let edited = text(&reencrypt(
        enc.as_bytes(),
        edited_plain.as_bytes(),
        Format::Toml,
        &ring,
    )?);
    let changed: Vec<&str> = enc
        .lines()
        .zip(edited.lines())
        .filter(|(a, b)| a != b)
        .map(|(a, _)| a)
        .filter(|l| !l.starts_with("rs_pass"))
        .collect();
    assert_eq!(changed.len(), 1, "{changed:?}");
    assert!(changed.iter().all(|l| l.starts_with("password")));
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn yaml_string_maps_round_trip(entries in proptest::collection::btree_map("[a-z_][a-z0-9_]{0,8}", ".{0,24}", 1..8)) {
        let ring = Ring::new()?;
        let mut doc = yaml_rust2::yaml::Hash::new();
        for (k, v) in &entries {
            doc.insert(Yaml::String(k.clone()), Yaml::String(v.clone()));
        }
        let mut input = String::new();
        yaml_rust2::YamlEmitter::new(&mut input).dump(&Yaml::Hash(doc)).map_err(|_| Error::Integrity)?;
        let enc = encrypt(input.as_bytes(), Format::Yaml, &vault_only(), &ring)?;
        let back = decrypt(&enc, Format::Yaml, &ring, false)?;
        prop_assert_eq!(yaml_value(&back)?, yaml_value(input.as_bytes())?);
    }
}
