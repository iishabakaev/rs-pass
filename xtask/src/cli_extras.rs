//! `cli-extras`: shell completions and the man page of the CLI as files, for the release
//! archives (`[dist] include` in `dist-workspace.toml`; docs/tech/tooling.md § Release). The CLI
//! generates both at run time; a host build prints them, so every target gets the same files.

use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

/// Output directory under the workspace root; `dist-workspace.toml` includes its subdirectories.
const OUT: &str = "target/dist-extra";

/// `rs-pass completions <shell>` → file name the shell looks for.
const COMPLETIONS: [(&str, &str); 5] = [
    ("bash", "rs-pass.bash"),
    ("zsh", "_rs-pass"),
    ("fish", "rs-pass.fish"),
    ("powershell", "_rs-pass.ps1"),
    ("elvish", "rs-pass.elv"),
];

pub(crate) fn write(root: &Path) -> Result<()> {
    let out = root.join(OUT);
    let completions = out.join("completions");
    let man = out.join("man");
    for dir in [&completions, &man] {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    for (shell, file) in COMPLETIONS {
        save(root, &["completions", shell], &completions.join(file))?;
    }
    save(root, &["man"], &man.join("rs-pass.1"))
}

/// Stdout of `cargo run -p rs-pass-cli -- <args>` into `dest`.
fn save(root: &Path, args: &[&str], dest: &Path) -> Result<()> {
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo
        .current_dir(root)
        .args(["run", "-q", "--locked", "-p", "rs-pass-cli", "--"])
        .args(args);
    let output = cargo.output().with_context(|| format!("run {cargo:?}"))?;
    if !output.status.success() || output.stdout.is_empty() {
        bail!(
            "{cargo:?}: {}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    fs::write(dest, &output.stdout).with_context(|| format!("write {}", dest.display()))
}
