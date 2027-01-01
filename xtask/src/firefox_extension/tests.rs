use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use anyhow::Result;
use tempfile::tempdir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use super::{CACHE, OUTPUT, PACKAGE, accept, stage};

const COSE: &[&str] = &["META-INF/cose.manifest", "META-INF/cose.sig"];
const LEGACY: &[&str] = &[
    "META-INF/manifest.mf",
    "META-INF/mozilla.sf",
    "META-INF/mozilla.rsa",
];

fn package(path: &Path, manifest: &[u8], background: &[u8], signature: &[&str]) -> Result<()> {
    let mut entries = vec![("manifest.json", manifest), ("background.js", background)];
    entries.extend(
        signature
            .iter()
            .map(|name| (*name, b"signature".as_slice())),
    );
    write_archive(path, &entries)
}

fn write_archive(path: &Path, entries: &[(&str, &[u8])]) -> Result<()> {
    let mut archive = ZipWriter::new(File::create(path)?);
    for &(name, bytes) in entries {
        archive.start_file(name, SimpleFileOptions::default())?;
        archive.write_all(bytes)?;
    }
    archive.finish()?;
    Ok(())
}

#[test]
fn duplicate_entry_is_rejected_even_when_the_last_copy_matches_the_build() -> Result<()> {
    let root = tempdir()?;
    let output = root.path().join(OUTPUT);
    let artifacts = root.path().join("signed");
    fs::create_dir_all(&output)?;
    fs::create_dir_all(&artifacts)?;
    fs::write(output.join("manifest.json"), b"{}")?;
    fs::write(output.join("background.js"), b"current build")?;
    let signed = artifacts.join("mozilla.xpi");
    write_archive(
        &signed,
        &[
            ("manifest.json", b"{}"),
            ("Background.js", b"old build"),
            ("background.js", b"current build"),
            (COSE[0], b"signature"),
            (COSE[1], b"signature"),
        ],
    )?;
    // ZipWriter disallows duplicate names. Rename in both headers without changing offsets.
    let mut bytes = fs::read(&signed)?;
    let mut renamed = 0;
    for offset in 0..bytes.len() {
        if bytes[offset..].starts_with(b"Background.js") {
            bytes[offset] = b'b';
            renamed += 1;
        }
    }
    assert_eq!(renamed, 2);
    fs::write(&signed, bytes)?;
    assert!(accept(root.path(), &artifacts).is_err());
    assert!(!root.path().join(CACHE).exists());
    assert!(!output.join(PACKAGE).exists());
    Ok(())
}

#[test]
fn only_matching_signed_package_survives_rebuild_and_stale_resources_are_removed() -> Result<()> {
    let root = tempdir()?;
    let output = root.path().join(OUTPUT);
    let artifacts = root.path().join("signed");
    fs::create_dir_all(&output)?;
    fs::create_dir_all(&artifacts)?;
    fs::write(output.join("manifest.json"), b"{}")?;
    fs::write(output.join("background.js"), b"current build")?;
    stage(root.path(), false)?;
    assert!(stage(root.path(), true).is_err());
    assert!(!output.join(PACKAGE).exists());

    let signed = artifacts.join("mozilla.xpi");
    package(&signed, b"{}", b"current build", &[])?;
    assert!(accept(root.path(), &artifacts).is_err());
    assert!(!root.path().join(CACHE).exists());
    package(&signed, b"{}", b"current build", COSE)?;
    accept(root.path(), &artifacts)?;
    assert_eq!(fs::read(output.join(PACKAGE))?, fs::read(&signed)?);
    package(&signed, b"{}", b"current build", LEGACY)?;
    accept(root.path(), &artifacts)?;
    let cached = fs::read(root.path().join(CACHE))?;
    assert_eq!(fs::read(output.join(PACKAGE))?, cached);

    fs::remove_file(output.join(PACKAGE))?;
    stage(root.path(), true)?;
    assert_eq!(fs::read(output.join(PACKAGE))?, cached);
    fs::write(output.join("background.js"), b"new build, same version")?;
    assert!(stage(root.path(), true).is_err());
    assert!(!output.join(PACKAGE).exists());
    stage(root.path(), false)?;
    assert!(!output.join(PACKAGE).exists());
    assert_eq!(fs::read(root.path().join(CACHE))?, cached);
    assert!(accept(root.path(), &artifacts).is_err());
    assert!(!output.join(PACKAGE).exists());
    Ok(())
}

#[test]
fn release_rejects_damaged_or_unsigned_cache_and_clears_previous_resource() -> Result<()> {
    let root = tempdir()?;
    let output = root.path().join(OUTPUT);
    let cache = root.path().join(CACHE);
    fs::create_dir_all(&output)?;
    fs::create_dir_all(cache.parent().unwrap())?;
    fs::write(output.join("manifest.json"), b"{}")?;
    fs::write(output.join("background.js"), b"current build")?;
    let assert_rejected = || -> Result<()> {
        fs::write(output.join(PACKAGE), b"previous release")?;
        assert!(stage(root.path(), true).is_err());
        assert!(!output.join(PACKAGE).exists());
        Ok(())
    };
    fs::write(&cache, b"truncated download")?;
    assert_rejected()?;
    package(&cache, b"{}", b"current build", &[])?;
    assert_rejected()
}

#[test]
fn manifest_formatting_is_allowed_but_changed_permissions_are_rejected() -> Result<()> {
    let root = tempdir()?;
    let output = root.path().join(OUTPUT);
    let artifacts = root.path().join("signed");
    fs::create_dir_all(&output)?;
    fs::create_dir_all(&artifacts)?;
    fs::write(
        output.join("manifest.json"),
        br#"{"permissions":["nativeMessaging"]}"#,
    )?;
    fs::write(output.join("background.js"), b"current build")?;
    let signed = artifacts.join("mozilla.xpi");
    package(
        &signed,
        b"{\n  \"permissions\": [\"nativeMessaging\"]\n}\n",
        b"current build",
        COSE,
    )?;
    accept(root.path(), &artifacts)?;
    assert_eq!(fs::read(output.join(PACKAGE))?, fs::read(&signed)?);
    package(
        &signed,
        br#"{"permissions":["nativeMessaging","tabs"]}"#,
        b"current build",
        COSE,
    )?;
    assert!(accept(root.path(), &artifacts).is_err());
    assert!(!output.join(PACKAGE).exists());
    Ok(())
}
