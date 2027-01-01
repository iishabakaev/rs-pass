//! Go SDK checks use native commands so the root gate also works on Windows.

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

pub(crate) fn check(root: &Path) -> Result<()> {
    let module = root.join("sdk/go");
    let output = Command::new("gofmt")
        .current_dir(&module)
        .args(["-l", "."])
        .output()
        .context("check Go SDK formatting")?;
    if !output.status.success() || !output.stdout.is_empty() {
        bail!(
            "Go SDK formatting differs; run mise run sdk:go:fmt:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for args in [
        ["mod", "tidy", "-diff"].as_slice(),
        ["vet", "./..."].as_slice(),
        ["test", "./..."].as_slice(),
    ] {
        super::run(Command::new("go").current_dir(&module).args(args))?;
    }
    Ok(())
}
