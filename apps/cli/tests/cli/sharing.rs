//! `rs-pass account key` + `vault share|join|members|remove-member` between two people.

use std::path::Path;

use predicates::prelude::*;
use rs_pass_vault::{OsKeyring, SecretKeyStore as _};
use secrecy::{ExposeSecret, SecretString};
use tempfile::TempDir;

use crate::{PASSWORD, bare};

/// One person with their own data dir and personal vault.
struct Person {
    data: TempDir,
    password: &'static str,
    key: String,
}

impl Person {
    fn new() -> Self {
        Self::with_password(PASSWORD)
    }

    fn with_password(password: &'static str) -> Self {
        let data = TempDir::new().expect("temp dir");
        let (_, kit) = rs_pass_vault::Vault::create_for_tests(
            &data.path().join("vault.rspass"),
            &SecretString::from(password),
        )
        .expect("vault");
        let key = kit.secret_key.to_text().expose_secret().to_owned();
        Self {
            data,
            password,
            key,
        }
    }

    fn run(&self, args: &[&str]) -> assert_cmd::assert::Assert {
        bare()
            .env("RS_PASS_DATA_DIR", self.data.path())
            .args(["--password-stdin", "--no-keystore"])
            .args(args)
            .write_stdin(format!("{}\n{}\n", self.password, self.key))
            .assert()
    }

    fn with_keyring(&self, ring: &Path, args: &[&str], first_unlock: bool) {
        let mut input = format!("{}\n", self.password);
        if first_unlock {
            input.push_str(&self.key);
            input.push('\n');
        }
        let output = bare()
            .env("RS_PASS_DATA_DIR", self.data.path())
            .env("RS_PASS_TEST_KEYRING", ring)
            .arg("--password-stdin")
            .args(args)
            .write_stdin(input)
            .output()
            .expect("run CLI");
        assert!(
            output.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn out(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args).success().get_output().clone();
        (
            String::from_utf8(output.stdout).expect("utf-8"),
            String::from_utf8(output.stderr).expect("utf-8"),
        )
    }
}

fn arg(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

/// `owner` shares its vault "Family" with `member` (public key), checking `number`.
fn share_family(owner: &Person, member: &str, number: &str) -> assert_cmd::assert::Assert {
    owner.run(&[
        "--vault",
        "Family",
        "vault",
        "share",
        "--member",
        member,
        "--safety-number",
        number,
    ])
}

#[test]
fn two_people_share_a_vault_through_a_folder() {
    let (alice, bob) = (Person::new(), Person::new());
    let shared = TempDir::new().expect("temp dir");
    let folder = arg(shared.path());
    let (family, _) = alice.out(&["vault", "create", "--name", "Family"]);
    alice
        .run(&["--vault", "Family", "add", "login", "--title", "Wifi"])
        .success();
    alice.out(&["--vault", "Family", "sync", "attach", folder]);

    let (member, stderr) = bob.out(&["account", "key"]);
    let number = stderr
        .trim()
        .strip_prefix("safety number: ")
        .expect("safety number");
    share_family(&alice, member.trim(), "00000 00000").failure();
    share_family(&alice, member.trim(), number).success();

    bob.out(&["vault", "join", folder, "--name", "Family"]);
    assert!(bob.out(&["--vault", "Family", "list"]).0.contains("Wifi"));
    bob.run(&["--vault", "Family", "add", "login", "--title", "Alarm"])
        .success();
    bob.out(&["--vault", "Family", "sync"]);
    alice.out(&["--vault", "Family", "sync"]);
    let (activity, _) = alice.out(&["--vault", "Family", "vault", "activity", "--json"]);
    let rows: Vec<serde_json::Value> = serde_json::from_str(&activity).expect("activity JSON");
    assert_eq!(rows.len(), 2, "both reporting devices' activity arrived");
    assert!(rows.iter().all(|row| row["action"] == "created"));
    assert!(rows.iter().any(|row| row["member"] == number));
    assert_ne!(rows[0]["device_id"], rows[1]["device_id"]);
    bob.out(&["--vault", "Family", "sync"]);
    alice.out(&["--vault", "Family", "sync"]);
    let (repeated, _) = alice.out(&["--vault", "Family", "vault", "activity", "--json"]);
    assert_eq!(
        repeated, activity,
        "signed snapshot retry added no duplicate"
    );
    let report = rows
        .iter()
        .find(|row| row["member"] == number)
        .expect("member report");
    let sender = report["device_id"].as_str().expect("verified device");
    let packet = shared
        .path()
        .join(family.trim())
        .join("devices")
        .join(format!("{sender}.activity"));
    let old_bytes = std::fs::read(&packet).expect("initial snapshot");
    bob.out(&["--vault", "Family", "get", "Alarm", "--reveal"]);
    bob.out(&["--vault", "Family", "sync"]);
    alice.out(&["--vault", "Family", "sync"]);
    let (newer, _) = alice.out(&["--vault", "Family", "vault", "activity", "--json"]);
    assert!(newer.contains("\"read\""));
    std::fs::write(&packet, old_bytes).expect("replay an older signed snapshot");
    alice.out(&["--vault", "Family", "sync"]);
    let (replayed, _) = alice.out(&["--vault", "Family", "vault", "activity", "--json"]);
    assert_eq!(newer, replayed, "replay cannot hide newer activity");
    bob.run(&["--vault", "Family", "vault", "activity"])
        .failure()
        .stderr(predicate::str::contains("VAULT-NOTOWNER"));
    assert!(
        alice
            .out(&["--vault", "Family", "list"])
            .0
            .contains("Alarm")
    );

    let members = alice.out(&["--vault", "Family", "vault", "members"]).0;
    assert_eq!(members.lines().count(), 2, "{members}");
    assert!(members.contains(number) && members.contains("(you)"));
    alice.out(&[
        "--vault",
        "Family",
        "vault",
        "remove-member",
        &number[..11],
        "--yes",
    ]);
    bob.run(&["--vault", "Family", "sync"]).failure();
    let (activity, _) = alice.out(&["--vault", "Family", "vault", "activity", "--json"]);
    let rows: Vec<serde_json::Value> = serde_json::from_str(&activity).expect("activity JSON");
    assert_eq!(rows.len(), 1, "the removed actor no longer appears");
}

#[test]
fn shared_keyring_keeps_the_owners_key_and_head_across_member_changes() -> anyhow::Result<()> {
    let alice = Person::new();
    let bob = Person::with_password("member fixture password");
    let ring = TempDir::new()?;
    let shared = TempDir::new()?;
    let folder = arg(shared.path());
    let a = OsKeyring::for_tests(ring.path(), alice.data.path())?;
    let b = OsKeyring::for_tests(ring.path(), bob.data.path())?;
    alice.with_keyring(ring.path(), &["vault", "create", "--name", "Family"], true);
    alice.out(&["--vault", "Family", "add", "login", "--title", "Wifi"]);
    alice.out(&["--vault", "Family", "sync", "attach", folder]);
    let (member, stderr) = bob.out(&["account", "key"]);
    let number = stderr
        .trim()
        .strip_prefix("safety number: ")
        .expect("number");
    share_family(&alice, member.trim(), number).success();
    let id = rs_pass_vault::folder_vault_id(shared.path())?;
    let list = ["--vault", "Family", "list"];
    alice.with_keyring(ring.path(), &list, false);
    let head = a.load_head(id)?.expect("owner head");
    assert!(head > rs_pass_model::Hlc::default());
    let check_owner = || -> anyhow::Result<()> {
        assert_eq!(a.load_head(id)?, Some(head));
        alice.with_keyring(ring.path(), &list, false);
        Ok(())
    };

    bob.with_keyring(
        ring.path(),
        &["vault", "join", folder, "--name", "Family"],
        true,
    );
    check_owner()?;
    bob.with_keyring(
        ring.path(),
        &["--vault", "Family", "add", "login", "--title", "Alarm"],
        false,
    );
    assert!(b.load_head(id)? > Some(head));
    bob.with_keyring(ring.path(), &["account", "rekey", "--yes"], false);
    bob.with_keyring(ring.path(), &list, false);
    check_owner()?;
    bob.with_keyring(
        ring.path(),
        &["--vault", "Family", "vault", "delete", "--yes"],
        false,
    );
    assert!(!rs_pass_vault::vault_path_in(bob.data.path(), id).exists());
    assert!(b.load(id)?.is_none() && b.load_head(id)?.is_none());
    check_owner()
}

#[test]
fn legacy_keyring_checks_the_selected_file_before_cli_migration() -> anyhow::Result<()> {
    let alice = Person::new();
    let ring = TempDir::new()?;
    let profile = OsKeyring::for_tests(ring.path(), alice.data.path())?;
    alice.out(&["vault", "create", "--name", "Family"]);
    let family = rs_pass_vault::find_vault_in(alice.data.path(), "Family")?.expect("Family");
    let id = family.id;
    let old = ring.path().join("rs-pass");
    std::fs::create_dir(&old)?;
    let key = old.join(id.to_string());
    let head = old.join(format!("{id}.head"));
    std::fs::write(&key, &alice.key)?;
    std::fs::write(&head, "7.1")?;
    let list = |password: &str| {
        bare()
            .env("RS_PASS_DATA_DIR", alice.data.path())
            .env("RS_PASS_TEST_KEYRING", ring.path())
            .args(["--password-stdin", "--vault", "Family", "list"])
            .write_stdin(format!("{password}\n"))
            .output()
    };
    assert!(!list("wrong")?.status.success());
    assert!(profile.load(id)?.is_none() && profile.load_head(id)?.is_none());
    let blocked = list(alice.password)?;
    assert!(!blocked.status.success());
    assert!(String::from_utf8_lossy(&blocked.stderr).contains("VAULT-ROLLBACK"));
    assert!(profile.load(id)?.is_some());
    assert_eq!(profile.load_head(id)?, Some(rs_pass_model::Hlc::new(7, 1)));
    alice.with_keyring(
        ring.path(),
        &["--vault", "Family", "--accept-rollback", "list"],
        false,
    );
    assert_eq!(profile.load_head(id)?, Some(rs_pass_model::Hlc::default()));
    assert!(list(alice.password)?.status.success());
    assert!(key.is_file());
    assert_eq!(std::fs::read_to_string(head)?, "7.1");
    Ok(())
}

#[test]
fn rekey_replaces_the_secret_key_of_every_vault() {
    let mut me = Person::new();
    me.out(&["vault", "create", "--name", "Work"]);
    me.run(&["--vault", "Work", "add", "login", "--title", "Jira"])
        .success();
    let (stdout, _) = me.out(&["account", "rekey", "--yes"]);
    let new_key = stdout
        .split_whitespace()
        .find(|w| w.starts_with("RP1-"))
        .expect("new Secret Key")
        .to_owned();
    me.run(&["list"]).failure();
    me.key = new_key;
    me.out(&["list"]);
    assert!(me.out(&["--vault", "Work", "list"]).0.contains("Jira"));
}

/// Logs (`*.log`) under `dir`, recursively.
#[cfg(unix)]
fn logs(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).expect("read dir").flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(logs(&path));
        } else if path.extension().is_some_and(|e| e == "log") {
            out.push(path);
        }
    }
    out
}

/// The old Secret Key stops working at rekey: a failing sync afterwards must not
/// swallow the new Emergency Kit.
#[cfg(unix)]
#[test]
fn rekey_prints_the_new_kit_even_when_the_sync_after_fails() {
    use std::os::unix::fs::PermissionsExt;

    let mut me = Person::new();
    let shared = TempDir::new().expect("temp dir");
    me.out(&["sync", "attach", arg(shared.path())]);
    me.out(&["sync"]);
    let own = logs(shared.path());
    let devices = own.first().and_then(|l| l.parent()).expect("devices dir");
    let set_mode = |mode| {
        std::fs::set_permissions(devices, std::fs::Permissions::from_mode(mode)).expect("chmod");
    };
    // The rekey appends to the existing log; the sync after it needs a new device log.
    set_mode(0o555);
    let output = me.run(&["account", "rekey", "--yes"]).get_output().clone();
    set_mode(0o755);
    let stdout = String::from_utf8(output.stdout).expect("utf-8");
    let stderr = String::from_utf8(output.stderr).expect("utf-8");
    let new_key = stdout
        .split_whitespace()
        .find(|w| w.starts_with("RP1-"))
        .unwrap_or_else(|| panic!("new Secret Key missing: {stderr}"))
        .to_owned();
    assert!(stderr.contains("warning:"), "{stderr}");
    me.key = new_key;
    me.out(&["list"]);
    me.out(&["sync"]);
}

#[test]
fn item_moves_to_another_vault_of_the_account() {
    let me = Person::new();
    me.out(&["vault", "create", "--name", "Work"]);
    me.run(&["add", "login", "--title", "Jira"]).success();
    me.out(&["vault", "move", "Jira", "--to", "Work"]);
    assert!(!me.out(&["list"]).0.contains("Jira"));
    assert!(me.out(&["--vault", "Work", "list"]).0.contains("Jira"));
}

#[test]
fn recreated_vault_keeps_items_and_invites_members_again() {
    let (alice, bob) = (Person::new(), Person::new());
    let (old, new) = (TempDir::new().expect("temp"), TempDir::new().expect("temp"));
    alice.out(&["vault", "create", "--name", "Family"]);
    alice
        .run(&["--vault", "Family", "add", "login", "--title", "Wifi"])
        .success();
    alice.out(&["--vault", "Family", "sync", "attach", arg(old.path())]);
    let (member, stderr) = bob.out(&["account", "key"]);
    let number = stderr
        .trim()
        .strip_prefix("safety number: ")
        .expect("number");
    let share = [
        "--vault",
        "Family",
        "vault",
        "share",
        "--member",
        member.trim(),
        "--safety-number",
        number,
    ];
    alice.out(&share);
    bob.out(&["vault", "join", arg(old.path()), "--name", "Family"]);

    let recreate = ["--vault", "Family", "vault", "recreate", "--yes"];
    alice.run(&recreate).failure(); // a folder holds one vault: needs --folder
    let (_, stderr) = alice.out(&[&recreate[..], &["--folder", arg(new.path())]].concat());
    assert!(
        stderr.contains("1 item(s)") && stderr.contains(number),
        "{stderr}"
    );
    assert!(alice.out(&["--vault", "Family", "list"]).0.contains("Wifi"));
    alice
        .run(&[
            "--vault",
            "Family (archived)",
            "add",
            "login",
            "--title",
            "X",
        ])
        .failure();

    bob.out(&["vault", "join", arg(new.path()), "--name", "Family 2"]);
    assert!(bob.out(&["--vault", "Family 2", "list"]).0.contains("Wifi"));
}

#[test]
fn irreversible_commands_need_yes() {
    let alice = Person::new();
    let (members, _) = alice.out(&["vault", "members"]);
    let own = members.split_whitespace().nth(1).expect("safety number");
    for args in [
        &["account", "rekey"][..],
        &["vault", "recreate"],
        &["vault", "remove-member", own],
    ] {
        alice.run(args).code(2).stderr(predicate::str::contains(
            "needs --yes with --password-stdin",
        ));
    }
    alice.out(&["list"]);
}

#[test]
fn vault_names_are_unique() {
    let alice = Person::new();
    let (work, _) = alice.out(&["vault", "create", "--name", "Work"]);
    alice
        .run(&["vault", "create", "--name", "work"])
        .code(1)
        .stderr(predicates::str::contains(format!(
            "a vault named \"Work\" already exists ({})",
            work.trim()
        )));
    alice.out(&["vault", "create", "--name", "Home"]);
    alice
        .run(&["--vault", "Home", "vault", "rename", "WORK"])
        .code(1)
        .stderr(predicates::str::contains("already exists"));
    alice.out(&["--vault", "Home", "vault", "rename", "home"]);

    // Files copied in from elsewhere can still clash: the name then selects nothing.
    let planted = alice.data.path().join("vaults").join("planted.rspass");
    let (mut other, _) =
        rs_pass_vault::Vault::create_for_tests(&planted, &SecretString::from(PASSWORD))
            .expect("vault");
    other.set_name("Work").expect("name");
    let other = other.id().to_string();
    alice.run(&["--vault", "Work", "list"]).code(1).stderr(
        predicates::str::contains("2 vaults are named \"Work\"")
            .and(predicates::str::contains(work.trim()))
            .and(predicates::str::contains(other.as_str())),
    );
}
