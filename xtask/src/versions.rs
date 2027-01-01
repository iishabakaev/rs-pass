//! Synchronize app manifests and the fuzz workspace's path packages in place.

use std::fs;
use std::ops::Range;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde_json::Value;

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone, Copy)]
enum Format {
    /// Top-level `"version"`.
    Json,
    /// `CFBundleShortVersionString` and `CFBundleVersion`.
    Plist,
    /// Path dependencies of the separate fuzz workspace.
    FuzzLock,
}

/// The rest read the version at build time: the iOS app extension and the Safari project from
/// `RS_PASS_VERSION` (task template `xcode`), the WXT manifest from `Cargo.toml`.
const MANIFESTS: [(&str, Format); 3] = [
    ("apps/desktop/src-tauri/tauri.conf.json", Format::Json),
    (
        "apps/desktop/src-tauri/gen/apple/rs-pass-desktop_iOS/Info.plist",
        Format::Plist,
    ),
    ("fuzz/Cargo.lock", Format::FuzzLock),
];

/// Writes `VERSION` into every manifest; with `check`, fails on a mismatch instead.
pub(crate) fn sync(root: &Path, check: bool) -> Result<()> {
    sync_version(root, check, VERSION)
}

fn sync_version(root: &Path, check: bool, version: &str) -> Result<()> {
    let mut differs = false;
    for (file, format) in MANIFESTS {
        let path = root.join(file);
        let text = fs::read_to_string(&path).with_context(|| format!("read {file}"))?;
        let updated = match format {
            Format::Json => json(&text, version),
            Format::Plist => plist(&text, version),
            Format::FuzzLock => fuzz_lock(&text, version),
        }
        .with_context(|| format!("{file}: version"))?;
        if updated == text {
            continue;
        }
        if check {
            eprintln!("{file}: version differs from {version}");
            differs = true;
        } else {
            fs::write(&path, updated).with_context(|| format!("write {file}"))?;
            println!("{file}: {version}");
        }
    }
    if differs {
        bail!("manifest versions differ from {version}: run `mise run release:versions`");
    }
    Ok(())
}

// Cargo writes one package per table. Leave sourced packages, the independent
// fuzz harness and every dependency edge byte-for-byte intact.
fn fuzz_lock(text: &str, version: &str) -> Result<String> {
    let mut tables = text.split("[[package]]");
    let mut result = String::from(tables.next().unwrap_or_default());
    let mut found = false;
    for package in tables {
        result.push_str("[[package]]");
        let field = |key| package.lines().find_map(|line| line.strip_prefix(key));
        let name = field("name = ").context("missing lockfile package name")?;
        if !name.starts_with("\"rs-pass-")
            || name == "\"rs-pass-fuzz\""
            || field("source = ").is_some()
        {
            result.push_str(package);
            continue;
        }
        let current = field("version = ").context("missing local package version")?;
        result.push_str(&package.replacen(
            &format!("version = {current}"),
            &format!("version = \"{version}\""),
            1,
        ));
        found = true;
    }
    if !found {
        bail!("missing local dependencies in fuzz lockfile");
    }
    Ok(result)
}

fn json(text: &str, version: &str) -> Result<String> {
    let mut expected: Value = serde_json::from_str(text)?;
    let current = expected
        .get("version")
        .and_then(Value::as_str)
        .context("no top-level \"version\"")?;
    if current == version {
        return Ok(text.to_owned());
    }
    expected["version"] = Value::from(version);
    let spans = value_spans(text, "\"version\"", "\"", "\"");
    replace_verified(text, spans, version, |candidate| {
        serde_json::from_str::<Value>(candidate).is_ok_and(|parsed| parsed == expected)
    })
}

fn plist(text: &str, version: &str) -> Result<String> {
    let mut current = text.to_owned();
    for key in ["CFBundleShortVersionString", "CFBundleVersion"] {
        let mut expected: plist::Dictionary = plist::from_bytes(current.as_bytes())?;
        if expected.get(key).and_then(plist::Value::as_string) == Some(version) {
            continue;
        }
        expected.insert(key.to_owned(), plist::Value::String(version.to_owned()));
        let tag = format!("<key>{key}</key>");
        let spans = value_spans(&current, &tag, "<string>", "</string>");
        current = replace_verified(&current, spans, version, |candidate| {
            plist::from_bytes::<plist::Dictionary>(candidate.as_bytes())
                .is_ok_and(|parsed| parsed == expected)
        })
        .context(key)?;
    }
    Ok(current)
}

/// Byte ranges of the values after each `key`: whitespace and `:` skipped, then `open` … `close`.
fn value_spans<'a>(
    text: &'a str,
    key: &'a str,
    open: &'a str,
    close: &'a str,
) -> impl Iterator<Item = Range<usize>> + 'a {
    text.match_indices(key).filter_map(move |(at, _)| {
        let rest = &text[at + key.len()..];
        let value = rest
            .trim_start_matches([' ', '\t', '\r', '\n', ':'])
            .strip_prefix(open)?;
        let start = text.len() - value.len();
        Some(start..start + value.find(close)?)
    })
}

/// The first candidate edit that `verify` accepts.
fn replace_verified(
    text: &str,
    spans: impl Iterator<Item = Range<usize>>,
    version: &str,
    verify: impl Fn(&str) -> bool,
) -> Result<String> {
    spans
        .map(|span| format!("{}{version}{}", &text[..span.start], &text[span.end..]))
        .find(|candidate| verify(candidate))
        .context("no value whose replacement changes only the version")
}

#[cfg(test)]
mod tests {
    use std::{fs, process::Command};

    use super::{MANIFESTS, fuzz_lock, json, plist, sync_version};

    #[test]
    fn locked_fuzz_check_accepts_the_release_bump_only_after_sync() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(MANIFESTS[0].0, r#"{"version":"0.1.1"}"#);
        write(
            MANIFESTS[1].0,
            r#"<plist version="1.0"><dict>
            <key>CFBundleVersion</key><string>0.1.1</string>
            <key>CFBundleShortVersionString</key><string>0.1.1</string>
            </dict></plist>"#,
        );
        write(
            "Cargo.toml",
            "[workspace]\nmembers=['model']\n[workspace.package]\nversion='0.1.1'",
        );
        write(
            "model/Cargo.toml",
            "[package]\nname='rs-pass-model'\nversion.workspace=true",
        );
        write("model/src/lib.rs", "");
        write(
            "fuzz/Cargo.toml",
            "[workspace]\n[package]\nname='rs-pass-fuzz'\nversion='0.0.0'\n[dependencies]\nrs-pass-model={path='../model'}",
        );
        write("fuzz/src/main.rs", "fn main() {}");
        let lock = r#"version = 4
[[package]]
name = "rs-pass-fuzz"
version = "0.0.0"
dependencies = ["rs-pass-model"]
[[package]]
name = "rs-pass-model"
version = "0.1.0"
"#;
        write("fuzz/Cargo.lock", lock);
        let check = || {
            Command::new(env!("CARGO"))
                .args([
                    "check",
                    "--offline",
                    "--bins",
                    "--locked",
                    "--manifest-path",
                ])
                .arg(root.join("fuzz/Cargo.toml"))
                .output()
                .unwrap()
        };
        assert!(sync_version(root, true, "0.1.1").is_err());
        assert_eq!(
            fs::read_to_string(root.join("fuzz/Cargo.lock")).unwrap(),
            lock
        );
        assert!(!check().status.success());
        sync_version(root, false, "0.1.1").unwrap();
        sync_version(root, true, "0.1.1").unwrap();
        let result = check();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    #[test]
    fn release_bump_preserves_fuzz_harness_and_registry_versions() {
        let unchanged = r#"version = 4

[[package]]
name = "rs-pass-fuzz"
version = "0.0.0"
dependencies = [
 "rs-pass-model",
 "rs-pass-crypto",
]

[[package]]
name = "rs-pass-external"
version = "0.1.0"
source = "registry+https://example.invalid/index"
checksum = "fixture"
"#;
        let local = r#"
[[package]]
name = "rs-pass-model"
version = "0.1.0"

[[package]]
name = "rs-pass-crypto"
version = "0.1.0"
"#;
        let text = format!("{unchanged}{local}").replace('\n', "\r\n");
        let updated = fuzz_lock(&text, "0.1.1").unwrap();
        let expected = format!("{unchanged}{}", local.replace("0.1.0", "0.1.1"));
        assert_eq!(updated, expected.replace('\n', "\r\n"));
        assert_eq!(fuzz_lock(&updated, "0.1.1").unwrap(), updated);
    }

    #[test]
    fn json_edit_changes_only_the_top_level_version() {
        let text = "{\n  \"name\": \"x\",\n  \"deps\": { \"version\": \"0.1.0\" },\n  \"version\": \"0.1.0\",\n  \"list\": [1, 2]\n}\n";
        let updated = json(text, "0.2.0").unwrap();
        assert_eq!(
            updated,
            text.replacen("\"version\": \"0.1.0\",", "\"version\": \"0.2.0\",", 1)
        );
    }

    #[test]
    fn json_with_the_version_is_unchanged() {
        let text = "{ \"version\": \"0.2.0\" }";
        assert_eq!(json(text, "0.2.0").unwrap(), text);
    }

    #[test]
    fn plist_edit_sets_both_bundle_versions_in_place() {
        let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">\n<dict>\n\t<key>CFBundleShortVersionString</key>\n\t<string>0.1.0</string>\n\t<key>CFBundleVersion</key>\n\t<string>0.1.0</string>\n\t<key>Other</key>\n\t<string>0.1.0</string>\n</dict>\n</plist>\n";
        let expected = text
            .replace(
                "<string>0.1.0</string>\n\t<key>CFBundleVersion",
                "<string>0.2.0</string>\n\t<key>CFBundleVersion",
            )
            .replace(
                "<string>0.1.0</string>\n\t<key>Other",
                "<string>0.2.0</string>\n\t<key>Other",
            );
        assert_eq!(plist(text, "0.2.0").unwrap(), expected);
    }
}
