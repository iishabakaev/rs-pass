//! Remove stale build registrations without touching installed applications or system defaults.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};

const FIREWALL: &str = "/usr/libexec/ApplicationFirewall/socketfilterfw";
const LAUNCH_SERVICES: &str = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";

pub(crate) fn clean(root: &Path, apply: bool) -> Result<()> {
    if !cfg!(target_os = "macos") {
        bail!("macOS only");
    }
    let root = root.canonicalize().context("resolve checkout path")?;
    for (tool, flag, label) in [
        (FIREWALL, "--listapps", "firewall"),
        (LAUNCH_SERVICES, "-dump", "LaunchServices"),
    ] {
        let inventory = output(tool, flag)?;
        let mut found = 0;
        for path in registered_paths(&inventory) {
            if !stale_build_path(&root, &path)? {
                continue;
            }
            found += 1;
            println!("{label}: {}", path.display());
            if apply {
                // Recheck immediately before mutation; a build may have recreated the path.
                if !stale_build_path(&root, &path)? {
                    bail!("build path changed during cleanup: {}", path.display());
                }
                let flag = if tool == FIREWALL { "--remove" } else { "-u" };
                let status = Command::new(tool).arg(flag).arg(&path).status()?;
                if !status.success() {
                    bail!("{label} cleanup failed; no privilege escalation attempted");
                }
            }
        }
        println!("{label}: {found} stale build registration(s)");
    }
    if !apply {
        println!(
            "Dry run. Review paths before authorizing --apply. Installed applications are excluded."
        );
    }
    Ok(())
}

fn output(tool: &str, flag: &str) -> Result<String> {
    let output = Command::new(tool)
        .arg(flag)
        .output()
        .with_context(|| format!("inspect {tool}"))?;
    if !output.status.success() {
        bail!("registration inventory failed: {tool}");
    }
    String::from_utf8(output.stdout).context("registration inventory is not UTF-8")
}

fn registered_paths(inventory: &str) -> BTreeSet<PathBuf> {
    inventory
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            let path = if let Some(path) = line.strip_prefix("path:") {
                let path = path.trim();
                // lsregister annotates paths with an interned-string address.
                match path.rsplit_once(" (0x") {
                    Some((path, address))
                        if address.strip_suffix(')').is_some_and(|hex| {
                            !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit())
                        }) =>
                    {
                        path
                    }
                    _ => path,
                }
            } else if let Some((number, path)) = line.split_once(':') {
                if !number.trim().chars().all(|c| c.is_ascii_digit()) || number.trim().is_empty() {
                    return None;
                }
                path.trim()
            } else {
                return None;
            };
            let path = Path::new(path);
            path.is_absolute().then(|| path.to_owned())
        })
        .collect()
}

fn stale_build_path(root: &Path, path: &Path) -> Result<bool> {
    if path.components().any(|part| {
        matches!(part, Component::ParentDir | Component::CurDir)
            || part.as_os_str() == "Applications"
    }) {
        return Ok(false);
    }
    let allowed = [root.join("target"), root.join("fuzz/target")];
    let Some(build) = allowed.iter().find(|build| path.starts_with(build)) else {
        return Ok(false);
    };
    if path == build {
        return Ok(false);
    }
    // Reject existing paths, dangling symlinks, inaccessible paths and symlinked ancestors.
    match fs::symlink_metadata(path) {
        Ok(_) => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("inspect registered build path"),
    }
    let relative = path.strip_prefix(root)?;
    let mut ancestor = root.to_owned();
    for part in relative.components() {
        ancestor.push(part);
        match fs::symlink_metadata(&ancestor) {
            Ok(metadata) if metadata.file_type().is_symlink() => return Ok(false),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
            Err(error) => return Err(error).context("inspect build path ancestor"),
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_selects_only_missing_builds_and_preserves_installed_apps() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        fs::create_dir_all(root.join("target/debug"))?;
        fs::write(root.join("target/debug/live-test"), b"test")?;
        let stale = root.join("target/debug/deps/old-test");
        let installed = root.join("Applications/rs-pass.app");
        let inventory = format!(
            "Total number of apps = 3\n1 : {}\n(Allow incoming connections)\n2 : {}\npath: {} (0x1940)\npath: {} (0x39e8)\n",
            stale.display(),
            installed.display(),
            root.join("target/debug/live-test").display(),
            stale.display(),
        );
        let selected: Vec<_> = registered_paths(&inventory)
            .into_iter()
            .filter_map(|path| match stale_build_path(&root, &path) {
                Ok(true) => Some(Ok(path)),
                Ok(false) => None,
                Err(error) => Some(Err(error)),
            })
            .collect::<Result<_>>()?;
        assert_eq!(selected, [stale]);
        for path in [
            PathBuf::from("/Applications/rs-pass.app"),
            root.join("target-old/missing"),
            root.join("target/../Applications/rs-pass.app"),
            root.join("target/debug/Applications/rs-pass.app"),
            root.join("target"),
        ] {
            assert!(!stale_build_path(&root, &path)?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn cleanup_refuses_symlinked_build_directories_and_dangling_links() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temporary = tempfile::tempdir()?;
        let root = temporary.path().canonicalize()?;
        fs::create_dir(root.join("installed"))?;
        symlink(root.join("installed"), root.join("target"))?;
        assert!(!stale_build_path(&root, &root.join("target/missing.app"))?);
        fs::create_dir_all(root.join("fuzz/target"))?;
        symlink(root.join("missing"), root.join("fuzz/target/dangling"))?;
        assert!(!stale_build_path(
            &root,
            &root.join("fuzz/target/dangling")
        )?);
        Ok(())
    }
}
