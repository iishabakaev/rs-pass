//! Source Terraform provider checks and local build, without a Registry upload.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, bail};

pub(crate) fn check(root: &Path) -> Result<()> {
    let module = root.join("integrations/terraform");
    check_notices(&module)?;
    let output = Command::new("gofmt")
        .current_dir(&module)
        .args(["-l", "."])
        .output()
        .context("check Terraform provider formatting")?;
    if !output.status.success() || !output.stdout.is_empty() {
        bail!(
            "Terraform provider formatting differs; run mise run integration:terraform:fmt:\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    for args in [
        ["mod", "verify"].as_slice(),
        ["mod", "tidy", "-diff"].as_slice(),
        ["vet", "./..."].as_slice(),
        ["test", "./..."].as_slice(),
    ] {
        super::run(Command::new("go").current_dir(&module).args(args))?;
    }
    Ok(())
}

fn check_notices(module: &Path) -> Result<()> {
    let output = Command::new("go")
        .current_dir(module)
        .args(["list", "-m", "all"])
        .output()
        .context("read Terraform provider module graph")?;
    if !output.status.success() {
        bail!("cannot read Terraform provider module graph");
    }
    let modules = String::from_utf8(output.stdout).context("Go module graph is not UTF-8")?;
    let mut expected = BTreeSet::new();
    for module in modules.lines().filter(|line| line.contains(' ')) {
        if module == "github.com/iishabakaev/rs-pass/sdk/go v0.0.0 => ../../sdk/go" {
            continue;
        }
        if module.contains(" => ") {
            bail!("unexpected Terraform dependency replacement; review its source and license");
        }
        expected.insert(module);
    }
    let notices = fs::read_to_string(module.join("THIRD_PARTY_NOTICES.txt"))
        .context("read Terraform dependency notices")?;
    let recorded: BTreeSet<_> = notices
        .lines()
        .filter_map(|line| line.strip_prefix("Module: "))
        .collect();
    if recorded != expected {
        bail!(
            "Terraform module graph differs from bundled notices; review licenses and update THIRD_PARTY_NOTICES.txt"
        );
    }
    Ok(())
}

pub(crate) fn build(root: &Path) -> Result<()> {
    let destination = root.join("target/terraform");
    fs::create_dir_all(&destination).context("create Terraform provider output directory")?;
    let executable = if cfg!(windows) {
        "terraform-provider-rspass.exe"
    } else {
        "terraform-provider-rspass"
    };
    super::run(
        Command::new("go")
            .current_dir(root.join("integrations/terraform"))
            .args(["build", "-trimpath", "-o"])
            .arg(destination.join(executable))
            .arg("."),
    )?;
    for (source, name) in [
        ("LICENSE", "LICENSE"),
        (
            "integrations/terraform/THIRD_PARTY_NOTICES.txt",
            "THIRD_PARTY_NOTICES.txt",
        ),
    ] {
        fs::copy(root.join(source), destination.join(name))
            .with_context(|| format!("copy provider {name}"))?;
    }
    Ok(())
}
