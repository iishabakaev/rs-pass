//! Member pairing uses the joining person's existing account, never the offerer's key.

use rs_pass_vault::{MemberKey, Vault as CoreVault};
use secrecy::SecretString;

use super::process::Running;
use crate::{PASSWORD, Vault};

fn direct_people() -> (Vault, Vault) {
    let (mut owner, member) = (Vault::init(), Vault::init());
    let id = owner
        .cmd(&["vault", "create", "--name", "Family"], &[])
        .env("RS_PASS_DATA_DIR", owner.dir.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let id = String::from_utf8(id).expect("vault id");
    owner.path =
        rs_pass_vault::vault_path_in(owner.dir.path(), id.trim().parse().expect("vault id"));
    owner.out(&["add", "login", "--title", "Wifi"], &["secret-wifi"]);
    owner
        .cmd(&["sync", "attach", "--p2p"], &[])
        .assert()
        .success();
    (owner, member)
}

fn shared_people() -> (Vault, Vault) {
    let (owner, member) = direct_people();
    let key = MemberKey::parse(member.out(&["account", "key"], &[]).trim()).expect("member key");
    owner
        .cmd(
            &[
                "vault",
                "share",
                "--member",
                &key.to_text(),
                "--safety-number",
                &key.safety_number(),
            ],
            &[],
        )
        .env("RS_PASS_DATA_DIR", owner.dir.path())
        .assert()
        .success();
    (owner, member)
}

fn offering(owner: &Vault) -> (Running, String) {
    let mut offerer = Running::spawn(owner, &["sync", "p2p", "pair", "--member", "--serve", "4"]);
    offerer.credentials(owner);
    let offer = offerer.stdout.prefixed("rspair1-");
    (offerer, offer)
}

fn joining(member: &Vault, offer: &str) -> (Running, String) {
    let mut joiner = Running::spawn(member, &["vault", "join", "--p2p", "--name", "Shared"]);
    joiner.credentials(member);
    joiner.send(offer);
    let code = joiner.stderr.prefixed("code: ");
    let code = code
        .split_whitespace()
        .nth(1)
        .expect("pairing code")
        .to_owned();
    (joiner, code)
}

#[test]
fn invited_person_pairs_into_their_account_and_reads_shared_data() {
    let (owner, member) = shared_people();
    let (mut offerer, offer) = offering(&owner);
    let (mut joiner, code) = joining(&member, &offer);
    offerer.send(&code);
    joiner.send(&code);
    assert!(joiner.finish().success(), "{}", joiner.stderr.text);
    assert!(offerer.finish().success(), "{}", offerer.stderr.text);
    let id = CoreVault::peek_id(&owner.path).expect("shared id");
    let path = rs_pass_vault::vault_path_in(member.dir.path(), id);
    let password = SecretString::from(PASSWORD);
    let key = rs_pass_crypto::SecretKey::parse(&member.secret_key).expect("member key");
    let vault = CoreVault::unlock(&path, &password, &key).expect("joined with member credentials");
    assert_eq!(vault.name().expect("name"), "Shared");
    assert_eq!(
        vault.member_key().to_text(),
        member.out(&["account", "key"], &[]).trim()
    );
    assert!(
        vault
            .list(rs_pass_vault::Scope::All)
            .expect("items")
            .iter()
            .any(|i| i.title == "Wifi")
    );
    assert!(vault.sync_p2p().expect("P2P settings").is_some());
    drop(vault);
    let owner_key = rs_pass_crypto::SecretKey::parse(&owner.secret_key).expect("owner key");
    assert!(CoreVault::unlock(&path, &password, &owner_key).is_err());
    assert!(!joiner.stdout.text.contains(&owner.secret_key));
    assert!(!joiner.stderr.text.contains(&owner.secret_key));
}

#[test]
fn mismatched_member_pairing_code_creates_no_vault() {
    let (owner, member) = shared_people();
    let (mut offerer, offer) = offering(&owner);
    let (mut joiner, code) = joining(&member, &offer);
    let wrong = if code == "000000" { "111111" } else { "000000" };
    joiner.send(wrong);
    assert!(!joiner.finish().success());
    assert!(
        joiner.stderr.text.contains("codes differ"),
        "{}",
        joiner.stderr.text
    );
    let id = CoreVault::peek_id(&owner.path).expect("shared id");
    assert!(!rs_pass_vault::vault_path_in(member.dir.path(), id).exists());
    // The offerer must also refuse; never leave an approved transfer waiting for a certificate.
    offerer.send(wrong);
    assert!(!offerer.finish().success());
}

#[test]
fn direct_invitation_authenticates_once_and_grants_the_selected_role() {
    let (owner, member) = direct_people();
    let mut inviter = Running::spawn(
        &owner,
        &["sync", "p2p", "invite", "--role", "viewer", "--serve", "5"],
    );
    inviter.credentials(&owner);
    let link = inviter.stdout.prefixed("rs-pass://invite/rspeer1-");
    let pin = inviter.stderr.prefixed("one-time invitation code: ");
    let pin = pin.strip_prefix("one-time invitation code: ").expect("PIN");
    assert!(pin.len() == 8 && pin.bytes().all(|b| b.is_ascii_digit()));

    let id = CoreVault::peek_id(&owner.path).expect("shared id");
    let path = rs_pass_vault::vault_path_in(member.dir.path(), id);
    let join_args = ["vault", "join", "--p2p", "--name", "Shared"];
    let mut wrong = Running::spawn(&member, &join_args);
    wrong.credentials(&member);
    wrong.send(&link);
    wrong.send(if pin == "00000000" {
        "11111111"
    } else {
        "00000000"
    });
    assert!(!wrong.finish().success());
    assert!(!path.exists());
    assert_eq!(owner.out(&["vault", "members"], &[]).lines().count(), 1);

    let mut joiner = Running::spawn(&member, &join_args);
    joiner.credentials(&member);
    joiner.send(&link);
    joiner.send(pin);
    let code = joiner.stderr.prefixed("code: ");
    let code = code.split_whitespace().nth(1).expect("confirmation code");
    let other = Vault::init();
    let mut replay = Running::spawn(&other, &join_args);
    replay.credentials(&other);
    replay.send(&link);
    replay.send(pin);
    assert!(!replay.finish().success());
    assert!(!rs_pass_vault::vault_path_in(other.dir.path(), id).exists());

    inviter.send(code);
    joiner.send(code);
    assert!(joiner.finish().success(), "{}", joiner.stderr.text);
    let password = SecretString::from(PASSWORD);
    let key = rs_pass_crypto::SecretKey::parse(&member.secret_key).expect("member key");
    let vault =
        CoreVault::unlock(&path, &password, &key).expect("joined with recipient credentials");
    assert_eq!(vault.name().expect("name"), "Shared");
    let own_role = vault
        .members()
        .expect("members")
        .into_iter()
        .find(|m| m.me)
        .expect("recipient")
        .role;
    assert_eq!(own_role, rs_pass_vault::Role::Viewer);
    assert!(
        vault
            .list(rs_pass_vault::Scope::All)
            .expect("items")
            .iter()
            .any(|i| i.title == "Wifi")
    );

    assert!(inviter.finish().success(), "{}", inviter.stderr.text);
}

#[test]
fn direct_invitation_denied_by_owner_creates_no_membership() {
    let (owner, member) = direct_people();
    let mut inviter = Running::spawn(&owner, &["sync", "p2p", "invite"]);
    inviter.credentials(&owner);
    let link = inviter.stdout.prefixed("rs-pass://invite/rspeer1-");
    let pin = inviter.stderr.prefixed("one-time invitation code: ");
    let mut joiner = Running::spawn(&member, &["vault", "join", "--p2p"]);
    joiner.credentials(&member);
    joiner.send(&link);
    joiner.send(pin.strip_prefix("one-time invitation code: ").expect("PIN"));
    let code = joiner.stderr.prefixed("code: ");
    let code = code.split_whitespace().nth(1).expect("confirmation code");
    joiner.send(code);
    inviter.send(if code == "000000" { "111111" } else { "000000" });
    assert!(!inviter.finish().success());
    assert!(!joiner.finish().success());
    let id = CoreVault::peek_id(&owner.path).expect("shared id");
    assert!(!rs_pass_vault::vault_path_in(member.dir.path(), id).exists());
    assert_eq!(owner.out(&["vault", "members"], &[]).lines().count(), 1);
}

#[test]
fn direct_member_join_refuses_other_transport_arguments_before_unlock() {
    for args in [
        vec!["vault", "join", "--p2p", "a-folder"],
        vec![
            "vault",
            "join",
            "--p2p",
            "--server",
            "https://example.test",
            "--vault-id",
            "00000000-0000-0000-0000-000000000000",
        ],
    ] {
        crate::bare().args(args).assert().code(2);
    }
}
