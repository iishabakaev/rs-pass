//! Keep the desktop's installable Firefox package paired with its unpacked build.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path};

use anyhow::{Context, Result, bail, ensure};
use zip::ZipArchive;

const OUTPUT: &str = "extension/.output/firefox-mv3";
const CACHE: &str = "target/extension/firefox/rs-pass.xpi";
const PACKAGE: &str = "rs-pass.xpi";
const MAX_PAYLOAD: u64 = 64 * 1024 * 1024;

pub(crate) fn stage(root: &Path, required: bool) -> Result<()> {
    let output = root.join(OUTPUT);
    remove_staged(&output)?;
    let cache = root.join(CACHE);
    if let Err(error) = validate(&cache, &output) {
        if required {
            return Err(error).context(
                "release requires a matching Mozilla-signed Firefox XPI (see docs/tech/firefox-signing.md)",
            );
        }
        println!("Firefox: cached XPI not staged: {error:#}; unpacked development build only.");
        return Ok(());
    }
    copy(&cache, &output.join(PACKAGE))?;
    println!("Firefox: matching Mozilla-signed XPI staged.");
    Ok(())
}

pub(crate) fn accept(root: &Path, artifacts: &Path) -> Result<()> {
    let output = root.join(OUTPUT);
    // A failed signing attempt must not leave a package from another build in resources.
    remove_staged(&output)?;
    let packages = fs::read_dir(artifacts)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "xpi"))
        .collect::<Vec<_>>();
    let [package] = packages.as_slice() else {
        bail!("Mozilla signing must return exactly one XPI");
    };
    validate(package, &output)?;
    let cache = root.join(CACHE);
    fs::create_dir_all(cache.parent().context("Firefox cache parent")?)?;
    copy(package, &cache)?;
    copy(&cache, &output.join(PACKAGE))?;
    println!("Firefox: signed XPI cached at {}", cache.display());
    Ok(())
}

fn remove_staged(output: &Path) -> Result<()> {
    match fs::remove_file(output.join(PACKAGE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove previously staged Firefox XPI"),
    }
}

fn copy(source: &Path, destination: &Path) -> Result<()> {
    fs::copy(source, destination)
        .with_context(|| format!("copy {} to {}", source.display(), destination.display()))?;
    Ok(())
}

/// Signature entries are a packaging check. Firefox verifies Mozilla's actual signature.
fn validate(package: &Path, output: &Path) -> Result<()> {
    let file = File::open(package).with_context(|| format!("open {}", package.display()))?;
    let mut archive = ZipArchive::new(file)?;
    // The indexed view has already collapsed duplicate central directory names.
    archive.validate_header_consistency()?;
    let mut payload = BTreeMap::new();
    collect_output(output, output, &mut payload)?;
    ensure!(
        payload.contains_key("manifest.json"),
        "Firefox manifest missing"
    );
    let mut names = BTreeSet::new();
    let mut signatures = BTreeSet::new();
    let mut total = 0_u64;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index)?;
        let name = entry.name()?.into_owned();
        ensure!(safe_name(&name), "invalid XPI entry path");
        ensure!(names.insert(name.clone()), "duplicate XPI entry: {name}");
        if entry.is_dir() {
            continue;
        }
        if let Some(mode) = entry.unix_mode() {
            ensure!(mode & 0o170_000 != 0o120_000, "XPI contains a symlink");
        }
        total = total
            .checked_add(entry.size())
            .context("XPI size overflow")?;
        ensure!(total <= MAX_PAYLOAD, "XPI exceeds payload size limit");
        let mut bytes = Vec::new();
        Read::take(&mut entry, MAX_PAYLOAD + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 <= MAX_PAYLOAD, "XPI entry too large");
        if name.starts_with("META-INF/") {
            if !bytes.is_empty() {
                signatures.insert(name);
            }
            continue;
        }
        let expected = payload
            .remove(&name)
            .with_context(|| format!("unexpected XPI entry: {name}"))?;
        // Mozilla reformats manifest.json while signing without changing its contents.
        let matches = if name == "manifest.json" {
            serde_json::from_slice::<serde_json::Value>(&bytes)?
                == serde_json::from_slice::<serde_json::Value>(&expected)?
        } else {
            bytes == expected
        };
        ensure!(matches, "XPI payload differs from build: {name}");
    }
    ensure!(
        payload.is_empty(),
        "XPI is missing files from the Firefox build"
    );
    let cose = ["META-INF/cose.manifest", "META-INF/cose.sig"];
    let pkcs7 = [
        "META-INF/manifest.mf",
        "META-INF/mozilla.sf",
        "META-INF/mozilla.rsa",
    ];
    ensure!(
        cose.iter().all(|name| signatures.contains(*name))
            || pkcs7.iter().all(|name| signatures.contains(*name)),
        "XPI has no Mozilla signature metadata"
    );
    Ok(())
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('\\')
        && Path::new(name)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn collect_output(
    root: &Path,
    directory: &Path,
    payload: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_output(root, &path, payload)?;
        } else {
            ensure!(kind.is_file(), "Firefox output contains a non-file entry");
            let name = path
                .strip_prefix(root)?
                .to_str()
                .context("non-UTF-8 build path")?
                .replace('\\', "/");
            if name != PACKAGE {
                payload.insert(name, fs::read(&path)?);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
