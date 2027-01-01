//! Shared-vault pairing preserves the recipient account and the existing membership rules.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use minicbor::{Decode, Encode};
use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_sync_proto::JoinInfo;
use rs_pass_vault::{
    Error, Node, P2pSettings, PeerAddr, Result, Role, Scope, Vault, VaultSource, join_offer,
};
use secrecy::{ExposeSecret, SecretString};

#[derive(Decode, Encode)]
#[cbor(map)]
struct Package {
    #[n(0)]
    vault: VaultId,
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    join: Vec<u8>,
    #[n(2)]
    secret_key: Option<SecretText>,
}

fn io(error: impl std::fmt::Display) -> Error {
    Error::KeyStore(error.to_string())
}

fn password(name: &str) -> SecretString {
    SecretString::from(format!("{name} independent password"))
}

fn note(vault: VaultId, title: &str) -> Item {
    Item {
        id: ItemId::new_random(),
        vault_id: vault,
        title: title.into(),
        tags: Vec::new(),
        favorite: false,
        notes: None,
        custom: Vec::new(),
        created: Timestamp(1),
        modified: Timestamp(1),
        deleted_at: None,
        attachments: rs_pass_model::Attachments::default(),
        kind: ItemKind::Note(Note {
            body: SecretText::from(title.to_owned()),
        }),
    }
}

fn titles(vault: &Vault) -> Result<Vec<String>> {
    let mut result: Vec<_> = vault
        .list(Scope::All)?
        .into_iter()
        .map(|i| i.title)
        .collect();
    result.sort();
    Ok(result)
}

fn has_secret_field(package: &[u8]) -> Result<bool> {
    let mut decoder = minicbor::Decoder::new(package);
    let fields = decoder.map().map_err(io)?.ok_or(Error::Format)?;
    for _ in 0..fields {
        if decoder.u8().map_err(io)? == 2 {
            return Ok(true);
        }
        decoder.skip().map_err(io)?;
    }
    Ok(false)
}

struct Device {
    vault: Vault,
    source: Arc<VaultSource>,
    node: Node,
}

struct Paired {
    owner: Device,
    member: Device,
    member_path: PathBuf,
    owner_key: SecretKey,
    member_key: SecretKey,
}

fn shut_down<const N: usize>(nodes: [Node; N]) {
    std::thread::scope(|scope| {
        for node in nodes {
            scope.spawn(move || node.shutdown());
        }
    });
}

fn pair_members(root: &Path, role: Role) -> Result<Paired> {
    let settings = P2pSettings::default();
    let (mut owner, owner_kit) = Vault::create_for_tests(&root.join("owner"), &password("owner"))?;
    let (member, member_kit) = Vault::create_for_tests(&root.join("account"), &password("member"))?;
    owner.share(member.member_key(), role)?;
    owner.put(note(owner.id(), "owner note"))?;
    owner.sync_attach_p2p(&settings)?;
    let source = VaultSource::new();
    let node = owner.start_p2p_node(&source)?;
    owner.sync_with_node(&node)?;
    source.serve(&owner)?;
    let package = owner.member_pairing_package()?;
    assert!(
        !has_secret_field(&package)?,
        "member package must omit the Secret Key field"
    );
    let owner_secret = owner_kit.secret_key.to_text();
    assert!(
        !package
            .windows(owner_secret.expose_secret().len())
            .any(|part| part == owner_secret.expose_secret().as_bytes())
    );
    let offer = node
        .offer(owner.id(), package, Duration::from_secs(30))
        .map_err(io)?;
    let text = offer.text().to_owned();
    let path = root.join("joined");
    let member_path = path.clone();
    let joining = std::thread::spawn(move || join_member(&member, &text, &path));
    let (code_sender, code_receiver) = std::sync::mpsc::channel();
    let (_, cert) = node
        .wait_pairing(|code| {
            let _ = code_sender.send(code.to_owned());
            true
        })
        .map_err(io)?;
    owner.add_paired_device(&cert)?;
    owner.sync_with_node(&node)?;
    source.serve(&owner)?;
    let (member, code) = joining.join().map_err(|_| io("joiner panicked"))??;
    assert_eq!(code_receiver.recv().map_err(io)?, code);
    Ok(Paired {
        owner: Device {
            vault: owner,
            source,
            node,
        },
        member,
        member_path,
        owner_key: owner_kit.secret_key,
        member_key: member_kit.secret_key,
    })
}

fn join_member(account: &Vault, offer: &str, path: &Path) -> Result<(Device, String)> {
    let settings = P2pSettings::default();
    let joining = join_offer(offer, &settings.node_config()).map_err(io)?;
    let code = joining.code();
    joining.confirm().map_err(io)?;
    let package = joining.wait_package(Duration::from_secs(30)).map_err(io)?;
    let vault = account.join_p2p_member(
        account.kek(),
        &package,
        joining.vault(),
        joining.offerer().clone(),
        path,
        &settings,
    )?;
    assert_eq!(vault.member_key(), account.member_key());
    let source = VaultSource::new();
    let node = vault.start_p2p_node(&source)?;
    source.serve(&vault)?;
    joining
        .send_cert_from(vault.own_cert_cbor()?, &node.addr())
        .map_err(io)?;
    Ok((
        Device {
            vault,
            source,
            node,
        },
        code,
    ))
}

#[test]
fn viewer_activity_syncs_over_direct_without_item_write_access() -> Result<()> {
    use rs_pass_vault::{ActivityAction, ActivitySource};
    let root = tempfile::tempdir().map_err(io)?;
    let mut paired = pair_members(root.path(), Role::Viewer)?;
    paired.member.vault.sync_with_node(&paired.member.node)?;
    let rows = paired.member.vault.list(Scope::Active)?;
    assert_eq!(rows.len(), 1);
    let id = rows[0].id;
    assert_eq!(paired.member.vault.get(id)?.title, "owner note");
    paired
        .member
        .vault
        .record_activity(ActivityAction::Read, ActivitySource::MobileAutofill, id);
    assert!(matches!(
        paired.member.vault.human_activity(),
        Err(Error::NotOwner)
    ));

    paired.member.vault.sync_with_node(&paired.member.node)?;
    paired.member.source.serve(&paired.member.vault)?;
    paired.owner.vault.sync_with_node(&paired.owner.node)?;
    let rows = paired.owner.vault.human_activity()?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].item, id);
    assert_eq!(rows[0].action, ActivityAction::Read);
    assert_eq!(rows[0].source, ActivitySource::MobileAutofill);
    assert_eq!(
        rows[0].member.as_deref(),
        Some(paired.member.vault.member_key().safety_number().as_str())
    );

    paired.owner.vault.sync_with_node(&paired.owner.node)?;
    assert_eq!(paired.owner.vault.human_activity()?, rows);
    shut_down([paired.owner.node, paired.member.node]);
    Ok(())
}

#[test]
fn editor_pairs_over_the_channel_and_both_accounts_converge() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let mut paired = pair_members(root.path(), Role::Editor)?;
    let report = paired.member.vault.sync_with_node(&paired.member.node)?;
    assert_eq!(report.unreachable_peers, 0);
    assert!(report.errors.is_empty());
    assert_eq!(titles(&paired.member.vault)?, ["owner note"]);
    paired
        .member
        .vault
        .put(note(paired.member.vault.id(), "member note"))?;
    paired.member.vault.sync_with_node(&paired.member.node)?;
    paired.member.source.serve(&paired.member.vault)?;
    let report = paired.owner.vault.sync_with_node(&paired.owner.node)?;
    assert!(report.errors.is_empty());
    assert_eq!(titles(&paired.owner.vault)?, ["member note", "owner note"]);
    assert!(
        Vault::unlock_key(&paired.member_path, &password("member"), &paired.member_key).is_ok()
    );
    assert!(matches!(
        Vault::unlock_key(&paired.member_path, &password("owner"), &paired.owner_key),
        Err(Error::Unlock)
    ));
    assert!(
        paired
            .owner
            .vault
            .p2p_peers()?
            .iter()
            .any(|peer| peer.id == paired.member.node.id())
    );
    shut_down([paired.owner.node, paired.member.node]);
    Ok(())
}

#[test]
fn viewer_pairs_reads_and_can_seed_without_exporting_an_account_key() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let mut paired = pair_members(root.path(), Role::Viewer)?;
    paired.member.vault.sync_with_node(&paired.member.node)?;
    assert_eq!(titles(&paired.member.vault)?, ["owner note"]);
    assert!(matches!(
        paired
            .member
            .vault
            .put(note(paired.member.vault.id(), "refused")),
        Err(Error::ReadOnly)
    ));
    assert!(matches!(
        paired.member.vault.pairing_package(&paired.member_key),
        Err(Error::NotOwner)
    ));
    let package = paired.member.vault.member_pairing_package()?;
    assert!(!has_secret_field(&package)?);
    let path = root.path().join("first-device");
    assert!(matches!(
        Vault::join_p2p(
            &package,
            paired.member.vault.id(),
            paired.member.node.addr(),
            &path,
            &password("owner"),
            &P2pSettings::default()
        ),
        Err(Error::NotMember)
    ));
    assert!(!path.exists());
    paired.member.vault.leave()?;
    assert!(matches!(
        paired.member.vault.member_pairing_package(),
        Err(Error::NotMember)
    ));
    shut_down([paired.owner.node, paired.member.node]);
    Ok(())
}

fn peer() -> PeerAddr {
    PeerAddr {
        id: [1; 32],
        addrs: Vec::new(),
        relay: None,
    }
}

fn join_package(account: &Vault, package: &[u8], id: VaultId, path: &Path) -> Result<Vault> {
    account.join_p2p_member(
        account.kek(),
        package,
        id,
        peer(),
        path,
        &P2pSettings::default(),
    )
}

#[test]
fn member_join_refuses_uninvited_removed_tampered_and_wrong_vault_packages_before_writing()
-> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut owner, owner_kit) =
        Vault::create_for_tests(&root.path().join("owner"), &password("owner"))?;
    let (member, _) = Vault::create_for_tests(&root.path().join("member"), &password("member"))?;
    let (stranger, _) =
        Vault::create_for_tests(&root.path().join("stranger"), &password("stranger"))?;
    assert!(matches!(
        owner.member_pairing_package(),
        Err(Error::NotMember)
    ));
    let old_package = owner.pairing_package(&owner_kit.secret_key)?;
    let mut unshared: Package = minicbor::decode(&old_package).map_err(io)?;
    unshared.secret_key = None;
    let unshared = minicbor::to_vec(&unshared).map_err(io)?;
    let unshared_path = root.path().join("unshared");
    assert!(matches!(
        join_package(&owner, &unshared, owner.id(), &unshared_path),
        Err(Error::NotMember)
    ));
    assert!(!unshared_path.exists());
    owner.share(member.member_key(), Role::Editor)?;
    let package = owner.member_pairing_package()?;
    let path = root.path().join("refused");
    assert!(matches!(
        join_package(&stranger, &package, owner.id(), &path),
        Err(Error::NotMember)
    ));
    assert!(!path.exists());
    assert!(matches!(
        member.join_p2p_shared(
            member.kek(),
            &package,
            owner.id(),
            peer(),
            &path,
            &P2pSettings::default()
        ),
        Err(Error::NotMember)
    ));
    assert!(!path.exists());
    let old_package = owner.pairing_package(&owner_kit.secret_key)?;
    assert!(matches!(
        join_package(&member, &old_package, owner.id(), &path),
        Err(Error::NotMember)
    ));
    assert!(!path.exists());
    assert!(matches!(
        join_package(&member, &package, VaultId::new_random(), &path),
        Err(Error::Format)
    ));
    assert!(!path.exists());
    let mut altered: Package = minicbor::decode(&package).map_err(io)?;
    let mut join = JoinInfo::from_cbor(&altered.join)?;
    join.epoch = join.epoch.saturating_add(1);
    altered.join = join.to_cbor()?;
    let altered = minicbor::to_vec(&altered).map_err(io)?;
    assert!(matches!(
        join_package(&member, &altered, owner.id(), &path),
        Err(Error::FolderMismatch)
    ));
    assert!(!path.exists());
    owner.remove_member(member.member_key().user_id)?;
    let removed = owner.member_pairing_package()?;
    assert!(matches!(
        join_package(&member, &removed, owner.id(), &path),
        Err(Error::NotMember)
    ));
    assert!(!path.exists());
    Ok(())
}

#[test]
fn member_package_refuses_an_existing_destination_without_overwriting() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut owner, _) = Vault::create_for_tests(&root.path().join("owner"), &password("owner"))?;
    let (member, _) = Vault::create_for_tests(&root.path().join("member"), &password("member"))?;
    owner.share(member.member_key(), Role::Editor)?;
    let package = owner.member_pairing_package()?;
    let path = root.path().join("existing");
    std::fs::write(&path, b"keep exact bytes").map_err(io)?;
    assert!(matches!(
        join_package(&member, &package, owner.id(), &path),
        Err(Error::Exists(_))
    ));
    assert_eq!(std::fs::read(&path).map_err(io)?, b"keep exact bytes");
    Ok(())
}
