use crate::Vault;

use super::write;

fn cipher_lines(encrypted: &str) -> Vec<&str> {
    encrypted.lines().filter(|l| l.contains("=ENC[")).collect()
}

#[test]
fn ini_detection_references_and_explicit_format_key_operations() {
    let vault = Vault::init();
    vault.out(&["add", "login", "--title", "Database"], &["vault-secret"]);
    let plain =
        "TOKEN=rs-pass://-/Database/password\n\n[database]\nuser=app\npassword=inline-secret\n";
    let input = write(&vault, "settings.INI", plain);
    let path = vault.dir.path().join("settings.rs-pass.ini");
    let file = path.to_str().expect("utf-8");
    vault.out(&["secrets", "encrypt", &input, "-o", file], &[]);
    let before = std::fs::read_to_string(&path).expect("encrypted INI");
    assert_eq!(cipher_lines(&before).len(), 2);
    assert!(!before.contains("inline-secret"));
    assert_eq!(
        vault.out(&["secrets", "decrypt", file, "--format", "ini"], &[]),
        plain
    );
    assert_eq!(
        vault.out(&["secrets", "decrypt", file, "--resolve"], &[]),
        plain.replace("rs-pass://-/Database/password", "vault-secret")
    );
    vault.out(&["secrets", "updatekeys", file, "--format", "ini"], &[]);
    let updated = std::fs::read_to_string(&path).expect("updated INI");
    assert_eq!(cipher_lines(&before), cipher_lines(&updated));
    vault.out(&["secrets", "rotate", file, "--format", "ini"], &[]);
    let rotated = std::fs::read_to_string(&path).expect("rotated INI");
    assert!(
        cipher_lines(&updated)
            .iter()
            .zip(cipher_lines(&rotated))
            .all(|(a, b)| *a != b)
    );
    assert_eq!(vault.out(&["secrets", "decrypt", file], &[]), plain);
    let override_file = write(&vault, "override.data", plain);
    let encrypted = vault.out(
        &["secrets", "encrypt", &override_file, "--format", "ini"],
        &[],
    );
    assert!(encrypted.contains("[database]\nuser=ENC[rsp1,"));
    vault.out(
        &[
            "secrets", "encrypt", &input, "--format", "binary", "-o", file,
        ],
        &[],
    );
    assert_eq!(
        vault.out(&["secrets", "decrypt", file, "--format", "binary"], &[]),
        plain
    );
}

#[cfg(unix)]
#[test]
fn ini_editor_keeps_unchanged_ciphertext_and_failed_edits_keep_file() {
    use std::os::unix::fs::PermissionsExt as _;

    let vault = Vault::init();
    let plain = "[db]\nuser=app\npassword=old-secret\n";
    let file = write(&vault, "edit.ini", plain);
    vault.out(&["secrets", "encrypt", &file, "--in-place"], &[]);
    let before = std::fs::read_to_string(&file).expect("encrypted INI");
    let editor = write(
        &vault,
        "editor",
        "#!/bin/sh\nsed 's/old-secret/new-secret/' \"$1\" > \"$1.new\" && mv \"$1.new\" \"$1\"\n",
    );
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).expect("executable");
    vault
        .cmd(&["secrets", "edit", &file, "--format", "ini"], &[])
        .env("VISUAL", &editor)
        .assert()
        .success();
    let edited = std::fs::read_to_string(&file).expect("edited INI");
    assert_eq!(
        before.lines().find(|l| l.starts_with("user=")),
        edited.lines().find(|l| l.starts_with("user="))
    );
    assert_ne!(
        before.lines().find(|l| l.starts_with("password=")),
        edited.lines().find(|l| l.starts_with("password="))
    );
    assert_eq!(
        vault.out(&["secrets", "decrypt", &file], &[]),
        plain.replace("old-secret", "new-secret")
    );
    let invalid_editor = write(
        &vault,
        "invalid-editor",
        "#!/bin/sh\nprintf '[db]\\npassword=one\\npassword=two\\n' > \"$1\"\n",
    );
    std::fs::set_permissions(&invalid_editor, std::fs::Permissions::from_mode(0o700))
        .expect("executable");
    vault
        .cmd(&["secrets", "edit", &file, "--format", "ini"], &[])
        .env("VISUAL", &invalid_editor)
        .assert()
        .failure();
    assert_eq!(
        std::fs::read_to_string(&file).expect("original kept"),
        edited
    );
}

#[test]
fn ini_stdin_round_trip_and_ambiguous_input_failure() {
    let vault = Vault::init();
    let encrypted = vault.out(
        &["secrets", "encrypt", "-", "--format", "ini"],
        &["[service]", "token=inline-secret"],
    );
    let lines: Vec<_> = encrypted.lines().collect();
    assert_eq!(
        vault.out(&["secrets", "decrypt", "-", "--format", "ini"], &lines),
        "[service]\ntoken=inline-secret\n"
    );
    let output = vault
        .cmd(
            &["secrets", "encrypt", "-", "--format", "ini"],
            &["[service]", "token=secret-marker", "token=another"],
        )
        .assert()
        .failure()
        .get_output()
        .clone();
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("secret-marker"));
}

#[cfg(unix)]
fn waiting_child(vault: &Vault, args: &[&str]) -> (std::process::Child, std::path::PathBuf) {
    use std::io::{BufRead as _, Write as _};
    use std::os::unix::{fs::PermissionsExt as _, process::CommandExt as _};
    use std::process::{Command, Stdio};

    let editor = write(
        vault,
        "waiting-editor",
        "#!/bin/sh\necho \"$1\"\nread -r go || exit 1\nprintf 'user=changed\\n' > \"$1\"\n",
    );
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();
    let mut child = Command::new(assert_cmd::cargo::cargo_bin!("rs-pass"))
        .args(["--password-stdin", "--no-keystore", "--vault"])
        .arg(&vault.path)
        .args(args)
        .env("VISUAL", editor)
        .env("RS_PASS_LOG", "rs_pass::commands::secrets=debug")
        .env("TMPDIR", vault.dir.path())
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "{}\n{}",
        crate::PASSWORD,
        vault.secret_key
    )
    .unwrap();
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    let path = std::path::PathBuf::from(ready.trim_end());
    assert!(path.starts_with(vault.dir.path()) && path.is_file());
    (child, path)
}

#[cfg(unix)]
#[test]
fn stale_editor_cannot_restore_removed_recipient() {
    use std::io::Write as _;
    let vault = Vault::init();
    let previous = Vault::init().out(&["secrets", "pubkey"], &[]);
    let file = write(&vault, "edit.ini", "user=original\n");
    vault.out(
        &[
            "secrets",
            "encrypt",
            &file,
            "--recipient",
            previous.trim(),
            "--in-place",
        ],
        &[],
    );
    let (mut child, _) = waiting_child(&vault, &["secrets", "edit", &file]);
    vault.out(&["secrets", "rotate", &file, "--replace-recipients"], &[]);
    let rotated = std::fs::read(&file).unwrap();
    writeln!(child.stdin.take().unwrap(), "go").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("file changed"));
    assert_eq!(std::fs::read(&file).unwrap(), rotated);
}

#[cfg(unix)]
#[test]
fn cancelling_after_editor_exit_preserves_original_while_writer_is_busy() -> anyhow::Result<()> {
    use rustix::process::{Pid, Signal, kill_process};
    use std::io::{BufRead as _, BufReader, Write as _};

    let vault = Vault::init();
    let output = vault.dir.path().join("output");
    std::fs::create_dir(&output)?;
    let file = write(&vault, "output/edit.ini", "user=original\n");
    vault.out(&["secrets", "encrypt", &file, "--in-place"], &[]);
    let original = std::fs::read(&file)?;
    let (mut child, plain) = waiting_child(&vault, &["secrets", "edit", &file]);
    let lock = std::fs::File::open(&output)?;
    lock.lock()?;
    writeln!(child.stdin.take().expect("editor input"), "go")?;
    let mut log = BufReader::new(child.stderr.take().expect("stderr"));
    let mut line = String::new();
    while !line.contains("waiting for the secrets writer lock") {
        line.clear();
        anyhow::ensure!(log.read_line(&mut line)? > 0, "edit exited before lock");
    }
    assert!(!plain.parent().expect("private directory").try_exists()?);
    kill_process(
        Pid::from_raw(i32::try_from(child.id())?).expect("pid"),
        Signal::TERM,
    )?;
    let (send, receive) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = send.send(child.wait());
    });
    let exited = receive.recv_timeout(std::time::Duration::from_secs(5));
    drop(lock);
    waiter.join().expect("writer waiter");
    assert!(!exited??.success());
    assert_eq!(std::fs::read(&file)?, original);
    assert_eq!(std::fs::read_dir(output)?.count(), 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn interrupted_commands_remove_private_directory() -> anyhow::Result<()> {
    use rustix::process::{Pid, Signal, kill_process_group, test_kill_process_group};

    let vault = Vault::init();
    let file = write(&vault, "edit.ini", "user=original\n");
    vault.out(&["secrets", "encrypt", &file, "--in-place"], &[]);
    for (signal, args) in [
        (
            Signal::INT,
            vec![
                "secrets",
                "exec-file",
                &file,
                "--",
                "sh",
                "-c",
                "echo \"$1\"; read -r go",
                "sh",
                "{}",
            ],
        ),
        (Signal::TERM, vec!["secrets", "edit", &file]),
    ] {
        let (mut child, path) = waiting_child(&vault, &args);
        let group = Pid::from_raw(i32::try_from(child.id())?).expect("process group");
        kill_process_group(group, signal)?;
        // Keep stdin open until the signal ends the command. EOF would mask a missed signal.
        let input = child.stdin.take();
        let (send, receive) = std::sync::mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let _ = send.send(child.wait());
        });
        let status = receive.recv_timeout(std::time::Duration::from_secs(5));
        drop(input);
        assert!(!status??.success());
        waiter.join().expect("command waiter");
        assert_eq!(test_kill_process_group(group), Err(rustix::io::Errno::SRCH));
        assert!(!path.exists());
        assert!(!path.parent().unwrap().exists());
    }
    Ok(())
}
