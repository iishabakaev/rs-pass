//! Build steps that `mise` tasks call (docs/tech/tooling.md § mise): `sidecar`, `versions`,
//! `cli-extras`, `go-sdk-check`.

mod cli_extras;
mod firefox_extension;
mod go_sdk;
mod macos_registrations;
mod terraform;
mod versions;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

const USAGE: &str = "usage: xtask sidecar [--target <triple|universal-apple-darwin>] | versions [--check] | cli-extras | firefox-extension stage [--required] | firefox-extension accept <signed-artifacts-dir> | go-sdk-check | terraform-check | terraform-build | macos-registrations [--apply]";
const NATIVE_HOST: &str = "rs-pass-native-host";
const UNIVERSAL_APPLE: &str = "universal-apple-darwin";

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("workspace root")?;
    let args: Vec<String> = env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["sidecar"] => sidecar(root, None),
        ["sidecar", "--target", target] => sidecar(root, Some(target)),
        ["versions"] => versions::sync(root, false),
        ["versions", "--check"] => versions::sync(root, true),
        ["cli-extras"] => cli_extras::write(root),
        ["go-sdk-check"] => go_sdk::check(root),
        ["terraform-check"] => terraform::check(root),
        ["terraform-build"] => terraform::build(root),
        ["macos-registrations"] => macos_registrations::clean(root, false),
        ["macos-registrations", "--apply"] => macos_registrations::clean(root, true),
        ["firefox-extension", "stage"] => firefox_extension::stage(root, false),
        ["firefox-extension", "stage", "--required"] => firefox_extension::stage(root, true),
        ["firefox-extension", "accept", artifacts] => {
            firefox_extension::accept(root, Path::new(artifacts))
        }
        _ => bail!(USAGE),
    }
}

/// Release native host as Tauri sidecar `binaries/rs-pass-native-host-<triple>`; universal macOS
/// = both Apple targets joined by `lipo`.
fn sidecar(root: &Path, target: Option<&str>) -> Result<()> {
    let host = host_tuple()?;
    let target = target.unwrap_or(&host);
    let out = root.join("apps/desktop/src-tauri/binaries");
    fs::create_dir_all(&out).with_context(|| format!("create {}", out.display()))?;
    if target != UNIVERSAL_APPLE {
        return build_sidecar(root, &host, target, &out).map(drop);
    }
    let mut parts = Vec::new();
    for arch in ["aarch64-apple-darwin", "x86_64-apple-darwin"] {
        parts.push(build_sidecar(root, &host, arch, &out)?);
    }
    let universal = out.join(format!("{NATIVE_HOST}-{UNIVERSAL_APPLE}"));
    run(Command::new("lipo")
        .args(["-create", "-output"])
        .arg(&universal)
        .args(&parts))
}

/// `cargo auditable build` of the host for `target` (no `--target` for the host itself, so
/// it shares `target/release` with `desktop:build`), copied to `out`.
fn build_sidecar(root: &Path, host: &str, target: &str, out: &Path) -> Result<PathBuf> {
    let ext = if target.contains("windows") {
        ".exe"
    } else {
        ""
    };
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo.current_dir(root).args([
        "auditable",
        "build",
        "--release",
        "--locked",
        "-p",
        NATIVE_HOST,
    ]);
    let mut built =
        env::var_os("CARGO_TARGET_DIR").map_or_else(|| root.join("target"), PathBuf::from);
    if target != host {
        cargo.args(["--target", target]);
        built.push(target);
    }
    run(&mut cargo)?;
    built.push("release");
    built.push(format!("{NATIVE_HOST}{ext}"));
    let dest = out.join(format!("{NATIVE_HOST}-{target}{ext}"));
    fs::copy(&built, &dest)
        .with_context(|| format!("copy {} to {}", built.display(), dest.display()))?;
    Ok(dest)
}

fn host_tuple() -> Result<String> {
    let output = Command::new("rustc")
        .args(["--print", "host-tuple"])
        .output()
        .context("run rustc --print host-tuple")?;
    if !output.status.success() {
        bail!("rustc --print host-tuple: {}", output.status);
    }
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

fn run(command: &mut Command) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run {command:?}"))?;
    if !status.success() {
        bail!("{command:?}: {status}");
    }
    Ok(())
}
