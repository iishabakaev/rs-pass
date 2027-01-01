//! P2P sync between in-process endpoints on localhost: pairing, convergence, refusals.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rs_pass_crypto::SecretKey;
use rs_pass_model::{Item, ItemId, ItemKind, Note, SecretText, Timestamp, VaultId};
use rs_pass_vault::{Error, Node, P2pSettings, Result, Scope, Vault, VaultSource, join_offer};
use secrecy::SecretString;

#[path = "p2p/hotp.rs"]
mod hotp;

fn io(e: impl std::fmt::Display) -> Error {
    Error::KeyStore(e.to_string())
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

fn titles(v: &Vault) -> Result<Vec<String>> {
    let mut t: Vec<_> = v.list(Scope::All)?.into_iter().map(|i| i.title).collect();
    t.sort();
    Ok(t)
}

fn pw() -> SecretString {
    SecretString::from("correct horse")
}

/// Shut `nodes` down at once: each waits for its connections to close.
fn shut_down<const N: usize>(nodes: [Node; N]) {
    std::thread::scope(|s| {
        for node in nodes {
            s.spawn(move || node.shutdown());
        }
    });
}

struct Device {
    vault: Vault,
    source: Arc<VaultSource>,
    node: Node,
}

/// A creates a P2P vault with one item; B pairs from A's offer (no LAN discovery, no relay),
/// handing back its running endpoint with the certificate.
fn paired(root: &Path) -> Result<(Device, Device, SecretKey)> {
    pair(root, true, false)
}

/// As [`paired`]; `report` = B sends its endpoint address with the certificate. A learns B's
/// address only from the pairing or from B dialling in: nobody adds it by hand. `delay_hello`:
/// see [`join_from_offer`].
fn pair(root: &Path, report: bool, delay_hello: bool) -> Result<(Device, Device, SecretKey)> {
    pair_with_history(root, report, delay_hello, History::Full)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum History {
    Full,
    Checkpoint,
    Reclaimed,
}

fn pair_with_history(
    root: &Path,
    report: bool,
    delay_hello: bool,
    history: History,
) -> Result<(Device, Device, SecretKey)> {
    let settings = P2pSettings::default();
    let (mut a, kit) = Vault::create_for_tests(&root.join("a.rspass"), &pw())?;
    let mut first = note(a.id(), "from a");
    a.put(first.clone())?;
    a.sync_attach_p2p(&settings)?;
    if history != History::Full {
        a.sync_now()?;
        first.favorite = true;
        a.put(first)?;
        a.compact_sync()?;
        if history == History::Reclaimed {
            assert!(a.reclaim_sync()?);
        }
        a.put(note(a.id(), "after checkpoint"))?;
    }
    let source = VaultSource::new();
    let node = a.start_p2p_node(&source)?;
    let offer = node
        .offer(
            a.id(),
            a.pairing_package(&kit.secret_key)?,
            Duration::from_secs(60),
        )
        .map_err(io)?;
    let text = offer.text().to_owned();
    let b_path = root.join("b.rspass");
    let joiner =
        std::thread::spawn(move || join_from_offer(&text, &settings, &b_path, report, delay_hello));
    let (codes_tx, codes_rx) = std::sync::mpsc::channel();
    let (_, cert) = node
        .wait_pairing(|code| {
            let _ = codes_tx.send(code.to_owned());
            true
        })
        .map_err(io)?;
    a.add_paired_device(&cert)?;
    source.serve(&a)?;
    let (b, joiner_code) = joiner.join().map_err(|_| io("joiner panicked"))??;
    assert_eq!(codes_rx.recv().map_err(io)?, joiner_code);
    let mut a_dev = Device {
        vault: a,
        source,
        node,
    };
    // Commit A's own frames so it serves them (the `listen` loop does this).
    a_dev.vault.sync_with_node(&a_dev.node)?;
    Ok((a_dev, b, kit.secret_key))
}

#[test]
fn direct_checkpoint_join_reads_tail_then_backfills_original_log() -> Result<()> {
    use rs_pass_sync_p2p::LogSource as _;

    let root = tempfile::tempdir().map_err(io)?;
    let (a, mut b, _) = pair_with_history(root.path(), true, false, History::Checkpoint)?;
    let report = b.vault.sync_with_node(&b.node)?;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(titles(&b.vault)?, ["after checkpoint", "from a"]);
    let item = b
        .vault
        .list(Scope::Active)?
        .into_iter()
        .find(|item| item.title == "from a")
        .ok_or(Error::Format)?;
    assert!(item.favorite);
    assert!(b.vault.history(item.id)?.is_empty());
    assert_eq!(
        b.source
            .heads(b.vault.id())
            .ok_or(Error::Format)?
            .devices
            .len(),
        1
    );

    let report = b.vault.sync_with_node(&b.node)?;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert!(b.vault.history(item.id)?.is_empty());
    assert_eq!(
        b.source
            .heads(b.vault.id())
            .ok_or(Error::Format)?
            .devices
            .len(),
        2
    );
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn fresh_direct_peer_joins_a_reclaimed_log_and_serves_its_unchanged_suffix() -> Result<()> {
    use rs_pass_sync_p2p::LogSource as _;

    let root = tempfile::tempdir().map_err(io)?;
    let (a, mut b, _) = pair_with_history(root.path(), true, false, History::Reclaimed)?;
    let report = b.vault.sync_with_node(&b.node)?;
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(titles(&b.vault)?, ["after checkpoint", "from a"]);
    let author = a
        .vault
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .ok_or(Error::Format)?
        .id;
    let vault = a.vault.id();
    let original = a
        .source
        .chunk(vault, author, 0, usize::MAX)
        .ok_or(Error::Format)?;
    let relayed = b
        .source
        .chunk(vault, author, 0, usize::MAX)
        .ok_or(Error::Format)?;
    assert!(original.base.is_some());
    assert!(relayed.base.is_some());
    assert_eq!(original.first, relayed.first);
    assert_eq!(original.head, relayed.head);
    let base = relayed.base.ok_or(Error::Format)?.seq;
    assert_eq!(
        a.source
            .chunk(vault, author, base, usize::MAX)
            .ok_or(Error::Format)?
            .frames,
        relayed.frames,
    );
    assert!(b.source.retained_checkpoint(vault).is_some());
    shut_down([a.node, b.node]);
    Ok(())
}

/// B's side of [`pair`]: joins from the offer `text`, starts its endpoint and sends its
/// certificate; returns B and the code it showed. `delay_hello`: the offering device starts
/// waiting at offer time and polls a few times before the new device says hello (the desktop
/// app), and must still ask to compare codes.
fn join_from_offer(
    text: &str,
    settings: &P2pSettings,
    b_path: &Path,
    report: bool,
    delay_hello: bool,
) -> Result<(Device, String)> {
    if delay_hello {
        // Two polls of the offerer (`POLL` in `sync-p2p` `pairing.rs`, 300 ms).
        std::thread::sleep(Duration::from_millis(600));
    }
    let joining = join_offer(text, &settings.node_config()).map_err(io)?;
    let code = joining.code();
    joining.confirm().map_err(io)?;
    let package = joining.wait_package(Duration::from_secs(30)).map_err(io)?;
    let (b, _) = Vault::join_p2p(
        &package,
        joining.vault(),
        joining.offerer().clone(),
        b_path,
        &pw(),
        settings,
    )?;
    let b_source = VaultSource::new();
    let b_node = b.start_p2p_node(&b_source)?;
    b_source.serve(&b)?;
    let cert = b.own_cert_cbor()?;
    if report {
        joining.send_cert_from(cert, &b_node.addr()).map_err(io)?;
    } else {
        joining.send_cert(cert).map_err(io)?;
    }
    let device = Device {
        vault: b,
        source: b_source,
        node: b_node,
    };
    Ok((device, code))
}

#[test]
fn paired_devices_converge() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, mut b, _) = pair(root.path(), true, true)?;
    b.vault.sync_with_node(&b.node)?;
    assert_eq!(titles(&b.vault)?, ["from a"]);
    b.vault.put(note(b.vault.id(), "from b"))?;
    b.vault.sync_with_node(&b.node)?;
    b.source.serve(&b.vault)?;
    let report = a.vault.sync_with_node(&a.node)?;
    assert!(report.errors.is_empty());
    assert_eq!(titles(&a.vault)?, ["from a", "from b"]);
    assert_eq!(a.vault.devices()?.len(), 2);
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn stranger_and_revoked_device_are_refused() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, mut b, _) = paired(root.path())?;
    b.vault.sync_with_node(&b.node)?;

    // A device of another vault (unknown key) gets nothing.
    let (mut stranger, _) = Vault::create_for_tests(&root.path().join("s.rspass"), &pw())?;
    stranger.sync_attach_p2p(&P2pSettings::default())?;
    let s_source = VaultSource::new();
    let s_node = stranger.start_p2p_node(&s_source)?;
    let peers = vec![a.node.addr()];
    let transport = s_node.transport(a.vault.id(), peers);
    assert!(rs_pass_sync_client::Transport::read_join(&transport)?.is_none());

    // Revoked: A stops serving B.
    let b_id = b
        .vault
        .devices()?
        .into_iter()
        .find(|d| d.current)
        .map(|d| d.id)
        .ok_or(Error::Format)?;
    a.vault.revoke_device(b_id)?;
    a.vault.put(note(a.vault.id(), "after revoke"))?;
    a.vault.sync_with_node(&a.node)?;
    a.source.serve(&a.vault)?;
    let report = b.vault.sync_with_node(&b.node)?;
    assert_eq!(report.unreachable_peers, 1, "A refuses the revoked device");
    assert!(!titles(&b.vault)?.contains(&"after revoke".to_owned()));
    shut_down([a.node, b.node, s_node]);
    Ok(())
}

#[test]
fn restored_backup_gets_later_own_records_back_from_a_peer() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, mut b, key) = paired(root.path())?;
    b.vault.sync_with_node(&b.node)?;
    let (b_path, copy) = (root.path().join("b.rspass"), root.path().join("b.backup"));
    rs_pass_vault::backup(&b_path, &copy)?;
    b.vault.put(note(b.vault.id(), "after backup"))?;
    b.vault.sync_with_node(&b.node)?;
    b.source.serve(&b.vault)?;
    a.vault.sync_with_node(&a.node)?;
    a.source.serve(&a.vault)?;
    assert_eq!(titles(&a.vault)?, ["after backup", "from a"]);
    // The running endpoint also holds its own SQLite reader. Restore after locking B.
    b.node.shutdown();
    drop(b.source);
    drop(b.vault);
    rs_pass_vault::restore(&copy, &b_path)?;
    let mut restored = Vault::unlock(&b_path, &pw(), &key)?;
    assert_eq!(titles(&restored)?, ["from a"]);
    b.source = VaultSource::new();
    b.node = restored.start_p2p_node(&b.source)?;
    let report = restored.sync_with_node(&b.node)?;
    assert!(report.errors.is_empty());
    assert_eq!(titles(&restored)?, ["after backup", "from a"]);
    // Its log continues where the peers saw it: no fork.
    restored.put(note(restored.id(), "after restore"))?;
    restored.sync_with_node(&b.node)?;
    b.source.serve(&restored)?;
    let report = a.vault.sync_with_node(&a.node)?;
    assert!(report.errors.is_empty());
    assert_eq!(
        titles(&a.vault)?,
        ["after backup", "after restore", "from a"]
    );
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn offerer_learns_where_the_joiner_is_from_the_joiner_dialling_in() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, mut b, _) = pair(root.path(), false, false)?;
    // B pulls from A (A's address came with the offer); A sees where B dialled from.
    b.vault.sync_with_node(&b.node)?;
    b.vault.put(note(b.vault.id(), "from b"))?;
    b.vault.sync_with_node(&b.node)?;
    b.source.serve(&b.vault)?;
    a.vault.sync_with_node(&a.node)?; // records B's address
    let report = a.vault.sync_with_node(&a.node)?;
    assert!(report.errors.is_empty());
    assert_eq!(titles(&a.vault)?, ["from a", "from b"]);
    assert!(a.vault.p2p_peers()?.iter().any(|p| p.id == b.node.id()));
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn joiner_reports_its_endpoint_when_pairing() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut a, b, _) = pair(root.path(), true, false)?;
    // Before B ever dials A, A's next round keeps the address B reported.
    a.vault.sync_with_node(&a.node)?;
    let book = a.vault.p2p_peers()?;
    let entry = book.iter().find(|p| p.id == b.node.id());
    assert!(
        entry.is_some_and(|p| b.node.addr().addrs.iter().any(|x| p.addrs.contains(x))),
        "{book:?}"
    );
    shut_down([a.node, b.node]);
    Ok(())
}

#[test]
fn refused_before_admission_then_reachable_on_the_same_node() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let settings = P2pSettings::default();
    let (mut a, kit) = Vault::create_for_tests(&root.path().join("a.rspass"), &pw())?;
    a.put(note(a.id(), "from a"))?;
    a.sync_attach_p2p(&settings)?;
    let source = VaultSource::new();
    let node = a.start_p2p_node(&source)?;
    let offer = node
        .offer(
            a.id(),
            a.pairing_package(&kit.secret_key)?,
            Duration::from_secs(60),
        )
        .map_err(io)?;
    let text = offer.text().to_owned();
    let b_path = root.path().join("b.rspass");
    let joiner = std::thread::spawn(move || -> Result<(Vault, Node, Arc<VaultSource>)> {
        let joining = join_offer(&text, &settings.node_config()).map_err(io)?;
        joining.confirm().map_err(io)?;
        let package = joining.wait_package(Duration::from_secs(30)).map_err(io)?;
        let (mut b, _) = Vault::join_p2p(
            &package,
            joining.vault(),
            joining.offerer().clone(),
            &b_path,
            &pw(),
            &settings,
        )?;
        let b_source = VaultSource::new();
        let b_node = b.start_p2p_node(&b_source)?;
        // Too early: A has not admitted this device yet.
        let early = b.sync_with_node(&b_node)?;
        assert_eq!(early.unreachable_peers, 1);
        assert!(
            !early.exchanged,
            "no peer reached: trash must not be purged"
        );
        joining
            .send_cert_from(b.own_cert_cbor()?, &b_node.addr())
            .map_err(io)?;
        Ok((b, b_node, b_source))
    });
    let (_, cert) = node.wait_pairing(|_| true).map_err(io)?;
    a.add_paired_device(&cert)?;
    a.sync_with_node(&node)?;
    source.serve(&a)?;
    let (mut b, b_node, _b_source) = joiner.join().map_err(|_| io("joiner panicked"))??;
    let report = b.sync_with_node(&b_node)?;
    assert_eq!(report.unreachable_peers, 0, "{report:?}");
    assert!(report.exchanged, "{report:?}");
    assert_eq!(titles(&b)?, ["from a"]);
    shut_down([node, b_node]);
    Ok(())
}

/// A device of the account pairs a further vault without the password: it opens with the
/// account key. Another account cannot use the same package.
#[test]
fn further_vault_pairs_into_the_account_with_its_key() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (a, b, _) = paired(root.path())?;
    let settings = P2pSettings::default();
    let kek = rs_pass_crypto::Kek::from_bytes(&a.vault.kek().to_bytes());
    let mut work = a.vault.create_vault(&kek, &root.path().join("a"), "Work")?;
    work.put(note(work.id(), "from work"))?;
    work.sync_attach_p2p(&settings)?;
    let source = VaultSource::new();
    let node = work.start_p2p_node(&source)?;
    let offer = node
        .offer(
            work.id(),
            work.pairing_package(&SecretKey::generate()?)?,
            Duration::from_secs(60),
        )
        .map_err(io)?;
    let text = offer.text().to_owned();
    let dir = root.path().to_path_buf();
    let (stranger, _) = Vault::create_for_tests(&root.path().join("c.rspass"), &pw())?;
    let joiner = std::thread::spawn(move || join_further_vault(&text, b, &stranger, &dir));
    let (_, cert) = node.wait_pairing(|_| true).map_err(io)?;
    work.add_paired_device(&cert)?;
    work.sync_with_node(&node)?;
    source.serve(&work)?;
    let (mut b_work, b_node) = joiner.join().map_err(|_| io("joiner panicked"))??;
    b_work.vault.sync_with_node(&b_work.node)?;
    assert_eq!(titles(&b_work.vault)?, ["from work"]);
    shut_down([a.node, node, b_node, b_work.node]);
    Ok(())
}

/// B's side of [`further_vault_pairs_into_the_account_with_its_key`]: `stranger` (another
/// account) is refused the package, then B joins with its account key. Returns B's endpoint of
/// the first vault too.
fn join_further_vault(
    text: &str,
    b: Device,
    stranger: &Vault,
    dir: &Path,
) -> Result<(Device, Node)> {
    let settings = P2pSettings::default();
    let other = dir.join("c").join("work.rspass");
    let joining = join_offer(text, &settings.node_config()).map_err(io)?;
    joining.confirm().map_err(io)?;
    let package = joining.wait_package(Duration::from_secs(30)).map_err(io)?;
    let refused = stranger.join_p2p_shared(
        stranger.kek(),
        &package,
        joining.vault(),
        joining.offerer().clone(),
        &other,
        &settings,
    );
    assert!(matches!(refused, Err(Error::NotMember)), "{refused:?}");
    assert!(!other.exists(), "nothing written for another account");
    let joined = b.vault.join_p2p_shared(
        b.vault.kek(),
        &package,
        joining.vault(),
        joining.offerer().clone(),
        &dir.join("b").join("work.rspass"),
        &settings,
    )?;
    let source = VaultSource::new();
    let node = joined.start_p2p_node(&source)?;
    source.serve(&joined)?;
    joining
        .send_cert_from(joined.own_cert_cbor()?, &node.addr())
        .map_err(io)?;
    let device = Device {
        vault: joined,
        source,
        node,
    };
    Ok((device, b.node))
}

#[test]
fn folder_device_and_direct_peer_exchange_records_through_one_vault() -> Result<()> {
    let root = tempfile::tempdir().map_err(io)?;
    let (mut bridge, mut peer, key) = paired(root.path())?;
    peer.vault.put(note(peer.vault.id(), "direct only"))?;
    peer.vault.sync_with_node(&peer.node)?;
    peer.source.serve(&peer.vault)?;
    let direct = bridge.vault.sync_with_node(&bridge.node)?;
    assert!(
        direct.errors.is_empty() && direct.unreachable_peers == 0,
        "{direct:?}"
    );
    assert_eq!(titles(&bridge.vault)?, ["direct only", "from a"]);
    let folder = root.path().join("folder");
    std::fs::create_dir(&folder).map_err(io)?;
    bridge.vault.sync_attach(&folder)?;
    let report = bridge.vault.sync_now_with_node(&bridge.node)?;
    assert!(
        report.errors.is_empty() && report.transport_errors.is_empty(),
        "{report:?}"
    );
    let mut nearby = Vault::join(&folder, &root.path().join("nearby"), &pw(), &key)?;
    assert_eq!(titles(&nearby)?, ["direct only", "from a"]);
    nearby.put(note(nearby.id(), "folder only"))?;
    nearby.sync_now()?;
    bridge.vault.sync_now_with_node(&bridge.node)?;
    bridge.source.serve(&bridge.vault)?;
    let report = peer.vault.sync_with_node(&peer.node)?;
    assert!(report.errors.is_empty(), "{report:?}");
    assert_eq!(
        titles(&peer.vault)?,
        ["direct only", "folder only", "from a"]
    );
    bridge
        .vault
        .sync_detach_method(rs_pass_vault::SyncMethod::Folder)?;
    assert!(bridge.vault.sync_p2p()?.is_some());
    assert!(bridge.vault.sync_folder()?.is_none());
    shut_down([bridge.node, peer.node]);
    Ok(())
}
