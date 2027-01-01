use super::{FileArgs, Output, emit};

#[test]
fn absolute_output_protects_relative_input_but_allows_independent_files() -> anyhow::Result<()> {
    use std::io::Write as _;

    const CHILD: &str = "RS_PASS_TEST_RELATIVE_INPUT";
    const CASE: &str = "commands::secrets::tests::absolute_output_protects_relative_input_but_allows_independent_files";
    // Keep cwd local to this test even when the temp directory is on another drive.
    if std::env::var_os(CHILD).is_none() {
        let dir = tempfile::tempdir()?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", CASE])
            .current_dir(dir.path())
            .env(CHILD, "1")
            .output()?;
        assert!(output.status.success());
        assert_eq!(std::fs::read(dir.path().join("source"))?, b"after");
        return Ok(());
    }
    let path = std::env::current_dir()?.join("source");
    let file = FileArgs {
        file: "source".into(),
        format: None,
    };
    std::fs::File::create_new(&path)?.write_all(b"before")?;
    let snapshot = std::fs::read(&file.file)?;
    std::fs::write(&path, b"after")?;
    let save = |output| {
        emit(
            &file,
            &Output {
                output: Some(output),
                in_place: false,
            },
            &snapshot,
            b"result",
        )
    };
    let conflict = save(path.clone()).expect_err("stale revision");
    assert!(conflict.to_string().contains("file changed"));
    assert_eq!(std::fs::read(&path)?, b"after");

    let other = path.with_file_name("other");
    std::fs::create_dir(&other)?;
    for destination in [path.with_file_name("out"), other.join("source")] {
        save(destination.clone())?;
        std::fs::write(&destination, b"independent")?;
        save(destination.clone())?;
        assert_eq!(std::fs::read(&destination)?, b"result");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn directory_alias_conflicts_and_second_file_links_are_ambiguous() -> anyhow::Result<()> {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("file");
    std::fs::write(&path, "later")?;
    let args = FileArgs {
        file: path.clone(),
        format: None,
    };
    let save = |path| {
        emit(
            &args,
            &Output {
                output: Some(path),
                in_place: false,
            },
            b"before",
            b"result",
        )
    };
    let alias = dir.path().join("alias");
    symlink(dir.path(), &alias)?;
    let conflict = save(alias.join("file")).unwrap_err();
    assert!(conflict.to_string().contains("file changed"));

    let hard = dir.path().join("hard");
    let soft = dir.path().join("soft");
    std::fs::hard_link(&path, &hard)?;
    symlink(&path, &soft)?;
    for link in [hard, soft] {
        assert!(
            save(link.clone())
                .unwrap_err()
                .to_string()
                .contains("--in-place")
        );
        assert_eq!(std::fs::read(link)?, b"later");
    }
    assert_eq!(std::fs::read(path)?, b"later");
    Ok(())
}
