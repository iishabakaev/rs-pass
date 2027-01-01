use rs_pass_model::ItemKind;
use rs_pass_vault::EmergencyKitV2;

use super::*;

const LOGIN_TITLE: &str = "Rail portal";
const RENAMED_LOGIN: &str = "Rail rewards";
const USERNAME: &str = "passenger@example.test";
const FIRST_PASSWORD: &str = "  fixture-platform-one ";
const NEXT_PASSWORD: &str = " fixture-platform-two  ";

pub(super) const PRIVATE_FIELDS: [&str; 5] = [
    LOGIN_TITLE,
    RENAMED_LOGIN,
    USERNAME,
    FIRST_PASSWORD,
    NEXT_PASSWORD,
];

struct LoginFile {
    dir: tempfile::TempDir,
    kit: EmergencyKitV2,
}

impl LoginFile {
    fn new() -> Self {
        let dir = tempfile::tempdir().expect("private directory");
        let password = SecretString::from(PASSWORD);
        let (_, kit) = LocalVaultV2::create_for_tests(&dir.path().join("source"), &password)
            .expect("signed vault");
        Self { dir, kit }
    }

    #[track_caller]
    fn command(&self, file: &str, args: &[&str], fields: &[&str], code: i32) -> String {
        let root = self.dir.path();
        let key = self.kit.secret_key.to_text();
        let pin = self.kit.pin.to_text();
        let credentials = [PASSWORD, key.expose_secret(), &pin];
        let input = [credentials.as_slice(), fields].concat();
        let mut cmd = local(root, Path::new(file));
        cmd.args(["--log-file", "log"]).args(args);
        let text = run(&mut cmd, &input, code);
        check_private(&fs::read_to_string(root.join("log")).expect("log"));
        for secret in credentials {
            assert!(!text.contains(secret), "credentials entered stdout");
        }
        if !args.contains(&"--reveal") {
            for secret in [FIRST_PASSWORD, NEXT_PASSWORD, OLD_BODY, NEW_BODY] {
                assert!(
                    !text.contains(secret.trim()),
                    "secret shown without --reveal"
                );
            }
        }
        text
    }

    fn add_login(&self) -> ItemId {
        let fields = [LOGIN_TITLE, USERNAME, FIRST_PASSWORD];
        let id = self.command("source", &["add", "--login"], &fields, 0);
        id.trim()
            .parse()
            .unwrap_or_else(|_| panic!("expected a login ID"))
    }
}

#[test]
fn restored_login_reveals_only_the_requested_password_version() {
    let vault = LoginFile::new();
    let root = vault.dir.path();
    let id = vault.add_login();
    let login = id.to_string();
    let first = vault.command("source", &["get", &login], &[], 0);
    assert!(first.contains(LOGIN_TITLE) && first.contains(USERNAME) && first.contains("********"));
    let fields = [RENAMED_LOGIN, "", NEXT_PASSWORD];
    let edit = vault.command("source", &["edit", &login, "--login"], &fields, 0);
    assert_eq!(edit.len(), 0);
    let current = LocalVaultV2::unlock(
        &root.join("source"),
        &SecretString::from(PASSWORD),
        &vault.kit.secret_key,
        &vault.kit.pin,
    )
    .expect("independent open")
    .get(id)
    .expect("signed item");
    let ItemKind::Login(changed) = current.kind else {
        panic!("expected a login");
    };
    assert!(changed.username.is_none());
    assert!(
        changed
            .password
            .is_some_and(|p| p.expose() == NEXT_PASSWORD)
    );

    let backup = vault.command("source", &["backup", "create", "saved"], &[], 0);
    assert_eq!(backup.len(), 0);
    fs::rename(root.join("source"), root.join("offline")).expect("take original offline");
    let restore = vault.command("restored", &["backup", "restore", "saved"], &[], 0);
    assert_eq!(restore.len(), 0);
    let list = vault.command("restored", &["list", "--json"], &[], 0);
    let rows = list_rows(&list);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0]["id"] == login
            && rows[0]["title"] == RENAMED_LOGIN
            && rows[0].get("username") == Some(&serde_json::Value::Null)
    );
    for (action, title, password, other) in [
        ("get", RENAMED_LOGIN, NEXT_PASSWORD, FIRST_PASSWORD),
        ("history", LOGIN_TITLE, FIRST_PASSWORD, NEXT_PASSWORD),
    ] {
        let masked = vault.command("restored", &[action, &login], &[], 0);
        assert!(masked.contains(title) && masked.contains("password  ********"));
        let shown = vault.command("restored", &[action, &login, "--reveal"], &[], 0);
        assert!(shown.contains(title) && !shown.contains(other.trim()));
        assert!(
            shown
                .lines()
                .any(|line| line.strip_prefix("password  ") == Some(password))
        );
        let previous = action == "history";
        assert_eq!(shown.contains(USERNAME), previous);
        assert_eq!(shown.matches("revision  ").count(), usize::from(previous));
    }
    assert!(!root.join("profile").exists());
}

#[test]
fn mixed_list_keeps_both_items_after_rejected_edits() {
    let vault = LoginFile::new();
    let login = vault.add_login().to_string();
    let login = login.as_str();
    let note = vault.command("source", &["add"], &[OLD_TITLE, OLD_BODY], 0);
    let note = note.trim();
    assert!(note.parse::<ItemId>().is_ok() && note != login);
    let path = vault.dir.path().join("source");
    let original = fs::read(&path).expect("original");
    for (args, fields) in [
        (&["edit", login][..], &[NEW_TITLE, NEW_BODY][..]),
        (
            &["edit", note, "--login"],
            &[RENAMED_LOGIN, USERNAME, NEXT_PASSWORD],
        ),
        (&["edit", login, "--login"], &[RENAMED_LOGIN, USERNAME, ""]),
        (&["add", "--login"], &["", USERNAME, NEXT_PASSWORD]),
    ] {
        vault.command("source", args, fields, 1);
        assert!(unchanged(&path, &original));
    }
    let list = vault.command("source", &["list"], &[], 0);
    assert!(list.contains(login) && list.contains(LOGIN_TITLE) && list.contains(USERNAME));
    assert!(list.contains(note) && list.contains(OLD_TITLE));
    let list = vault.command("source", &["list", "--json"], &[], 0);
    let rows = list_rows(&list);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|row| row["id"] == login
        && row["type"] == "login"
        && row["title"] == LOGIN_TITLE
        && row["username"] == USERNAME));
    assert!(
        rows.iter()
            .any(|row| row["id"] == note && row["type"] == "note" && row["title"] == OLD_TITLE)
    );
    let saved = vault.command("source", &["get", login, "--reveal"], &[], 0);
    assert!(saved.contains(FIRST_PASSWORD) && !saved.contains(OLD_BODY));
    let saved = vault.command("source", &["get", note, "--reveal"], &[], 0);
    assert!(saved.contains(OLD_BODY) && !saved.contains(FIRST_PASSWORD.trim()));
}
