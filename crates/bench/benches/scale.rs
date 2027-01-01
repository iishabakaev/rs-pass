//! A vault of `BENCH_ITEMS` (default 10 000) logins: open, list, search, suggest, times,
//! export, locked reader (cold open, warm request), get, update, re-seal, join, pull.

use std::path::{Path, PathBuf};
use std::time::Instant;

use criterion::measurement::WallTime;
use criterion::{BatchSize, BenchmarkGroup, Criterion, criterion_group, criterion_main};
use rs_pass_bench::{PASSWORD, SUGGEST_PAGE};
use rs_pass_crypto::{Kek, SecretKey, SuggestKey, SymmetricKey as _};
use rs_pass_ffi::{LockedAccount, Target};
use rs_pass_model::{ItemId, SecretText};
use rs_pass_vault::{LockedVault, MemberKey, Result, Role, Scope, Vault};
use secrecy::SecretString;
use tempfile::TempDir;

/// Group size for multi-second benches; criterion's minimum.
const SLOW_SAMPLES: usize = 10;
/// Group size for millisecond benches.
const FAST_SAMPLES: usize = 50;
/// Items of the personal copy with [`rs_pass_bench::REVISIONS`] revisions.
const REVISED: usize = 100;

fn size(path: &Path) -> u64 {
    std::fs::metadata(path).map_or(0, |m| m.len())
}

/// Bytes of all files under `dir`.
fn tree_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .flatten()
            .map(|e| {
                let path = e.path();
                if path.is_dir() {
                    tree_size(&path)
                } else {
                    size(&path)
                }
            })
            .sum()
    })
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("dir");
    for entry in std::fs::read_dir(from).expect("read dir").flatten() {
        let (src, dst) = (entry.path(), to.join(entry.file_name()));
        if src.is_dir() {
            copy_tree(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).expect("copy");
        }
    }
}

/// Main vault: `n` logins, shared with one member, pushed to `folder`.
struct Fixture {
    _dir: TempDir,
    n: usize,
    path: PathBuf,
    kek: Kek,
    secret_key: SecretKey,
    member: MemberKey,
    ids: Vec<ItemId>,
    folder: PathBuf,
    /// `folder` after the first push; restored before each pull.
    folder_copy: PathBuf,
    /// Second device of the main vault, joined before the logins were put.
    second: PathBuf,
    second_kek: Kek,
    /// Main vault before sharing: personal, never synced after the copy.
    personal: PathBuf,
    data_dir: PathBuf,
    suggest_key: SuggestKey,
}

fn fixture() -> Fixture {
    let n = rs_pass_bench::item_count();
    let dir = tempfile::tempdir().expect("temp dir");
    // Own data dir: the locked reader opens every vault file in it.
    let data_dir = dir.path().join("data");
    std::fs::create_dir_all(&data_dir).expect("data dir");
    let path = data_dir.join("vault.rspass");
    let (mut vault, kek, secret_key) = rs_pass_bench::create(&path).expect("vault");
    let folder = dir.path().join("sync");
    std::fs::create_dir_all(&folder).expect("folder");
    vault.sync_attach(&folder).expect("attach");
    vault.sync_now().expect("sync");
    let second = dir.path().join("second.rspass");
    let password = SecretString::from(PASSWORD);
    drop(Vault::join(&folder, &second, &password, &secret_key).expect("second device"));
    let second_kek = Vault::unlock_key(&second, &password, &secret_key).expect("kek");

    let started = Instant::now();
    let ids = rs_pass_bench::add_logins(&mut vault, n).expect("put");
    eprintln!("put {n} items: {:?}", started.elapsed());
    drop(vault);
    let personal = dir.path().join("personal.rspass");
    std::fs::copy(&path, &personal).expect("copy");

    let mut vault = Vault::unlock_with_key(&path, &kek).expect("open");
    let (bob, _) =
        Vault::create(&dir.path().join("bob.rspass"), &SecretString::from("bob")).expect("member");
    let member = bob.member_key();
    vault.share(member.clone(), Role::Editor).expect("share");
    let started = Instant::now();
    vault.sync_now().expect("sync");
    eprintln!("first push of {n} items: {:?}", started.elapsed());
    eprintln!(
        "vault file {} KiB, sync folder {} KiB",
        size(&path) / 1024,
        tree_size(&folder) / 1024
    );
    let suggest_key = SuggestKey::generate().expect("suggest key");
    vault
        .store_locked_index(&data_dir, &suggest_key)
        .expect("locked index");
    let folder_copy = dir.path().join("sync-copy");
    copy_tree(&folder, &folder_copy);
    Fixture {
        _dir: dir,
        n,
        path,
        kek,
        secret_key,
        member,
        ids,
        folder,
        folder_copy,
        second,
        second_kek,
        personal,
        data_dir,
        suggest_key,
    }
}

/// Unlocked reads of the main vault.
fn read(group: &mut BenchmarkGroup<'_, WallTime>, fx: &Fixture) {
    group.sample_size(SLOW_SAMPLES);
    group.bench_function("open_with_kek", |b| {
        b.iter(|| Vault::unlock_with_key(&fx.path, &fx.kek).expect("open"));
    });
    let vault = Vault::unlock_with_key(&fx.path, &fx.kek).expect("open");
    group.sample_size(FAST_SAMPLES);
    group.bench_function("list", |b| {
        b.iter(|| vault.list(Scope::Active).expect("list"));
    });
    group.bench_function("search", |b| {
        b.iter(|| vault.search("site77 acc", Scope::Active).expect("search"));
    });
    // Autofill suggest: rank every tier for a page, then open both matches.
    assert_eq!(vault.rank(SUGGEST_PAGE).len(), 2);
    group.bench_function("suggest_rank", |b| {
        b.iter(|| {
            vault
                .rank(SUGGEST_PAGE)
                .into_iter()
                .map(|(tier, _)| vault.get(tier.id))
                .collect::<Result<Vec<_>>>()
                .expect("get")
        });
    });
    // Identities for the iOS identity store after unlock (PERF-27), instead of a locked open.
    group.bench_function("locked_tiers", |b| {
        b.iter(|| vault.locked_tiers(Scope::Active).expect("tiers").len());
    });
    group.sample_size(SLOW_SAMPLES);
    group.bench_function("export_all", |b| {
        b.iter(|| vault.export().collect::<Result<Vec<_>>>().expect("export"));
    });
}

/// Reads from a fresh open: first `times()`, the locked autofill store.
fn read_fresh(group: &mut BenchmarkGroup<'_, WallTime>, fx: &Fixture) {
    group.sample_size(SLOW_SAMPLES);
    // The first `times()` after unlock opens every secret tier; later calls hit the cache.
    group.bench_function("times_first", |b| {
        b.iter_batched(
            || Vault::unlock_with_key(&fx.path, &fx.kek).expect("open"),
            |mut vault| {
                let times = vault.times().expect("times");
                (vault, times)
            },
            BatchSize::PerIteration,
        );
    });
    group.bench_function("locked_open", |b| {
        b.iter(|| LockedVault::open(&fx.path, &fx.data_dir, &fx.suggest_key).expect("locked"));
    });
    // Later requests of the same provider process: freshness check, then rank.
    let data_dir = fx.data_dir.to_str().expect("utf-8 temp dir");
    let key = fx.suggest_key.to_bytes().to_vec();
    let account = LockedAccount::open(data_dir, key).expect("account");
    let page = Target::Web {
        url: SUGGEST_PAGE.into(),
    };
    group.sample_size(FAST_SAMPLES);
    group.bench_function("locked_request", |b| {
        b.iter(|| {
            assert!(!account.stale());
            account.suggestions(&page)
        });
    });
}

/// Member removal, new device join and second device pull of the main vault.
fn sync(group: &mut BenchmarkGroup<'_, WallTime>, fx: &Fixture) {
    group.sample_size(SLOW_SAMPLES);
    // Removing a member rotates the keys (items are not re-sealed).
    group.bench_function("remove_member", |b| {
        b.iter_batched(
            || {
                let copy = tempfile::tempdir().expect("temp dir");
                std::fs::copy(&fx.path, copy.path().join("v.rspass")).expect("copy");
                let vault = Vault::unlock_with_key(&copy.path().join("v.rspass"), &fx.kek);
                (copy, vault.expect("open"))
            },
            |(_copy, mut vault)| vault.remove_member(fx.member.user_id).expect("remove"),
            BatchSize::PerIteration,
        );
    });
    // A new device: Argon2 once, then every log replayed.
    let password = SecretString::from(PASSWORD);
    group.bench_function("join_from_folder", |b| {
        b.iter_batched(
            || tempfile::tempdir().expect("temp dir"),
            |target| {
                let path = target.path().join("j.rspass");
                Vault::join(&fx.folder, &path, &password, &fx.secret_key).expect("join")
            },
            BatchSize::PerIteration,
        );
    });
    group.bench_function("join_from_checkpoint", |b| {
        let prepared = tempfile::tempdir().expect("temp dir");
        let source = prepared.path().join("sync");
        copy_tree(&fx.folder_copy, &source);
        let mut owner = Vault::join(
            &source,
            &prepared.path().join("owner.rspass"),
            &password,
            &fx.secret_key,
        )
        .expect("join checkpoint writer");
        owner.compact_sync().expect("publish checkpoint");
        b.iter_batched(
            || {
                let target = tempfile::tempdir().expect("temp dir");
                copy_tree(&source, &target.path().join("sync"));
                target
            },
            |target| {
                let path = target.path().join("j.rspass");
                Vault::join(
                    &target.path().join("sync"),
                    &path,
                    &password,
                    &fx.secret_key,
                )
                .expect("join checkpoint")
            },
            BatchSize::PerIteration,
        );
    });
    // A device that last synced before the logins: one round pulls all of them.
    let second = || {
        std::fs::remove_dir_all(&fx.folder).expect("remove folder");
        copy_tree(&fx.folder_copy, &fx.folder);
        let copy = tempfile::tempdir().expect("temp dir");
        let path = copy.path().join("second.rspass");
        std::fs::copy(&fx.second, &path).expect("copy");
        (
            copy,
            Vault::unlock_with_key(&path, &fx.second_kek).expect("open"),
        )
    };
    let (_copy, mut vault) = second();
    let report = vault.sync_now().expect("pull");
    assert!(
        report.errors.is_empty() && report.pulled >= fx.n,
        "{report:?}"
    );
    group.bench_function(format!("pull_{}_shared", fx.n), |b| {
        b.iter_batched(
            second,
            |(copy, mut vault)| {
                let report = vault.sync_now().expect("pull");
                (copy, vault, report)
            },
            BatchSize::PerIteration,
        );
    });
}

/// Item with [`rs_pass_bench::REVISIONS`] revisions: read, then save with a changed note.
fn get_update(group: &mut BenchmarkGroup<'_, WallTime>, vault: &mut Vault, id: ItemId, name: &str) {
    let current = vault.get(id).expect("get");
    let mut saves = 0_u64;
    group.bench_function(name, |b| {
        b.iter_batched(
            || {
                saves += 1;
                let mut item = current.clone();
                item.notes = Some(SecretText::from(format!("update {saves}")));
                item
            },
            |item| vault.put(item).expect("put"),
            BatchSize::SmallInput,
        );
    });
}

/// Get and update on the personal copy, update on the shared main vault (membership check
/// per write). Mutates both files, so it runs last.
fn write(group: &mut BenchmarkGroup<'_, WallTime>, fx: &Fixture) {
    group.sample_size(FAST_SAMPLES);
    let id = fx.ids[0];
    let mut personal = Vault::unlock_with_key(&fx.personal, &fx.kek).expect("open");
    rs_pass_bench::revise(&mut personal, &fx.ids[..REVISED.min(fx.n)]).expect("revise");
    group.bench_function("get_item", |b| {
        b.iter(|| personal.get(id).expect("get"));
    });
    get_update(group, &mut personal, id, "update_item");
    let mut shared = Vault::unlock_with_key(&fx.path, &fx.kek).expect("open");
    rs_pass_bench::revise(&mut shared, &[id]).expect("revise");
    get_update(group, &mut shared, id, "update_item_shared");
}

fn scale(c: &mut Criterion) {
    let fx = fixture();
    let mut group = c.benchmark_group(format!("vault_{}", fx.n));
    read(&mut group, &fx);
    read_fresh(&mut group, &fx);
    sync(&mut group, &fx);
    write(&mut group, &fx);
    group.finish();
}

criterion_group!(benches, scale);
criterion_main!(benches);
