//! Schema selection precedes any connection settings that can rewrite a vault.

use std::path::{Path, PathBuf};
use std::{fs, io};

use rs_pass_model::VaultId;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, config::DbConfig};
use rusqlite_migration::{M, Migrations};

use super::{Profile, SCHEMA_1, Store, v2};
use crate::{Error, Result};

const CREATING: &str = "-creating";
const JOURNALS: [&str; 3] = ["-journal", "-wal", "-shm"];

// Only applied to an empty staging file. No defaults for fields absent from V1.
const SCHEMA_2: &str = "
ALTER TABLE records ADD COLUMN sig_generation INTEGER NOT NULL CHECK(sig_generation > 0);
ALTER TABLE records ADD COLUMN key_epoch INTEGER NOT NULL CHECK(key_epoch BETWEEN 1 AND 4294967295);
INSERT INTO meta(key, value) VALUES ('format_version', 4);
";

pub(super) fn migrate_v1(conn: &mut Connection) -> Result<()> {
    migrate(conn, &Migrations::new(vec![M::up(SCHEMA_1)]))
}

fn migrate(conn: &mut Connection, steps: &Migrations<'_>) -> Result<()> {
    use rusqlite_migration::{Error as Migration, MigrationDefinitionError as Definition};
    steps.to_latest(conn).map_err(|e| match e {
        Migration::MigrationDefinition(Definition::DatabaseTooFarAhead) => Error::NewerFormat,
        Migration::RusqliteError { err, .. } => Error::Storage(err),
        _ => Error::Format,
    })
}

impl Store {
    /// Resolve parent links before SQLite opens a new file with NOFOLLOW.
    /// This checks the name, without reserving it for the caller.
    pub(crate) fn new_destination(path: &Path) -> Result<PathBuf> {
        let destination = destination(path)?;
        vacant(&destination, path)?;
        Ok(destination)
    }

    /// Read the on-disk profile without creating, configuring or migrating a database.
    pub(crate) fn inspect_profile(path: &Path) -> Result<Profile> {
        inspect_path(path, None)
    }

    /// Identify a legacy file without migrating it or recovering a journal.
    pub(crate) fn inspect_v1_id(path: &Path) -> Result<VaultId> {
        let conn = immutable(path)?;
        check(&conn, Some(Profile::V1))?;
        let id = conn.query_row("SELECT value FROM meta WHERE key='vault_id'", [], |r| {
            r.get(0)
        })?;
        Ok(VaultId::from_bytes(id))
    }

    pub(crate) fn v1_companion(path: &Path, suffix: &str, id: Option<VaultId>) -> bool {
        if JOURNALS.contains(&suffix) {
            return matches!(Self::inspect_profile(path), Err(Error::Format));
        }
        let numbered = suffix
            .strip_prefix(".pre-rekey.")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
        (numbered || matches!(suffix, ".before-restore" | ".pre-rekey"))
            && id.is_some_and(|expected| Self::inspect_v1_id(path).ok() == Some(expected))
    }

    pub(crate) fn open_v2(path: &Path) -> Result<Self> {
        let path = destination(path)?;
        absent(&sibling(&path, CREATING), &path)?;
        let conn = open_checked(&path, Profile::V2)?;
        // A local V2 file never uses WAL. Do not convert an unexpected file
        // while the caller has yet to authenticate the owner.
        if conn.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))? != "delete" {
            return Err(Error::Format);
        }
        Self::configure(&conn)?;
        Ok(Self {
            conn,
            path,
            cache_dir: None,
        })
    }

    pub(crate) fn v2_copy_source(path: &Path) -> Result<PathBuf> {
        let source = destination(path)?;
        absent(&sibling(&source, CREATING), path)?;
        no_journals(&source, path)?;
        Ok(source)
    }

    /// Only for a checked source or our private staging file. Never run
    /// migrations, recover a journal or change the source's journal mode.
    pub(crate) fn with_v2_snapshot<T>(
        path: &Path,
        read: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        no_journals(path, path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let mut conn = Connection::open_with_flags(path, flags)?;
        // Even a read-only WAL connection can create sidecars on first read.
        // Request the exclusive lock before SQLite attempts to open a WAL.
        conn.execute_batch("PRAGMA locking_mode=EXCLUSIVE")?;
        let tx = conn.transaction()?;
        check_v2(&tx)?;
        if tx.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))? != "delete" {
            return Err(Error::Format);
        }
        read(&tx)
    }

    /// The callback writes the header and device together inside our transaction.
    /// No handle to the staging file can escape into the live session.
    pub(crate) fn create_v2_exclusive(
        path: &Path,
        write: impl FnOnce(&Connection) -> Result<()>,
    ) -> Result<Self> {
        Self::create_v2_checked(path, write, |_, ()| Ok(())).map(|(store, ())| store)
    }

    /// Verify the committed, closed staging database before publishing it.
    pub(crate) fn create_v2_checked<T>(
        path: &Path,
        write: impl FnOnce(&Connection) -> Result<T>,
        verify: impl FnOnce(&Path, &T) -> Result<()>,
    ) -> Result<(Self, T)> {
        let destination = Self::new_destination(path)?;
        let reservation = Reservation::new(&destination, path)?;
        vacant(&destination, path)?;
        let stage = tempfile::Builder::new()
            .suffix(CREATING)
            .tempfile_in(&reservation.0)
            .map_err(io_error("stage new vault"))?;
        let written = populate(&stage, write).and_then(|(identity, value)| {
            stage
                .as_file()
                .sync_all()
                .map_err(io_error("flush new vault"))?;
            verify(stage.path(), &value)?;
            Ok((identity, value))
        });
        #[cfg(unix)]
        if let Err(error) = ensure_reserved(stage.path(), stage.as_file()) {
            stage.into_temp_path().disable_cleanup(true);
            return Err(error);
        }
        let (identity, value) = written?;
        vacant(&destination, path)?;
        stage
            .persist_noclobber(&destination)
            .map_err(|e| reserve_error(path, e.error))?;
        drop(reservation);
        #[cfg(unix)]
        fs::File::open(destination.parent().ok_or(Error::Format)?)
            .and_then(|dir| dir.sync_all())
            .map_err(io_error("flush vault directory"))?;

        no_journals(&destination, path)?;
        let store = Self::open_v2(&destination)?;
        if v2::identity(store.conn())? != identity {
            return Err(Error::Format);
        }
        Ok((store, value))
    }
}

fn populate<T>(
    stage: &tempfile::NamedTempFile,
    write: impl FnOnce(&Connection) -> Result<T>,
) -> Result<(v2::Identity, T)> {
    let mut conn = open_new(stage.path(), stage.as_file())?;
    Store::configure(&conn)?;
    let steps = Migrations::new(vec![M::up(SCHEMA_1), M::up(SCHEMA_2)]);
    migrate(&mut conn, &steps)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let value = write(&tx)?;
    check_v2(&tx)?;
    let identity = v2::identity(&tx)?;
    tx.commit()?;
    conn.close().map_err(|(_, e)| Error::Storage(e))?;
    Ok((identity, value))
}

pub(super) fn check_v2(conn: &Connection) -> Result<()> {
    check(conn, Some(Profile::V2)).map(drop)
}

fn writable() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW
}

pub(super) fn open_new(path: &Path, file: &fs::File) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, writable())?;
    #[cfg(unix)]
    ensure_reserved(path, file)?;
    if file.metadata().map_err(io_error("check new vault"))?.len() != 0
        || !conn.query_row(
            "SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema)
                AND (SELECT user_version FROM pragma_user_version)=0",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::Format);
    }
    Ok(conn)
}

#[cfg(unix)]
pub(super) fn ensure_reserved(path: &Path, file: &fs::File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let held = file.metadata().map_err(io_error("check reservation"))?;
    let named = path
        .symlink_metadata()
        .map_err(io_error("check new vault path"))?;
    if (held.dev(), held.ino()) != (named.dev(), named.ino()) {
        return Err(Error::Exists(path.to_path_buf()));
    }
    Ok(())
}

fn inspect_path(path: &Path, expected: Option<Profile>) -> Result<Profile> {
    check(&immutable(path)?, expected)
}

fn immutable(path: &Path) -> Result<Connection> {
    let path = path.canonicalize().map_err(io_error("locate vault"))?;
    if !path.is_file() {
        return Err(Error::Format);
    }
    // Even a read-only WAL connection can create -wal and -shm. This advisory
    // probe sees only the main file. Never use it to authorize a write.
    let mut uri = url::Url::from_file_path(path).map_err(|()| Error::Format)?;
    uri.query_pairs_mut().append_pair("immutable", "1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI;
    Ok(Connection::open_with_flags(uri.as_str(), flags)?)
}

pub(super) fn open_checked(path: &Path, expected: Profile) -> Result<Connection> {
    let path = match expected {
        Profile::V1 => path.canonicalize().map_err(io_error("locate vault"))?,
        // open_v2 already anchored the parent, keeping the final name literal.
        Profile::V2 => path.to_path_buf(),
    };
    inspect_path(&path, Some(expected))?;
    let mut conn = Connection::open_with_flags(&path, writable())?;
    // Recheck the actual file under SQLite's locks, including any recovered journal.
    let tx = conn.transaction()?;
    check(&tx, Some(expected))?;
    tx.commit()?;
    Ok(conn)
}

fn check(conn: &Connection, expected: Option<Profile>) -> Result<Profile> {
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    let version: i64 = conn
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .map_err(|_| Error::Format)?;
    let profile = match version {
        0 | 1 => Profile::V1,
        2 if expected != Some(Profile::V1) => Profile::V2,
        2.. => return Err(Error::NewerFormat),
        _ => return Err(Error::Format),
    };
    if expected.is_some_and(|p| p != profile) {
        return Err(Error::Format);
    }
    if profile == Profile::V2 {
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    }
    let meta: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='meta' AND type='table' AND rootpage>0)",
        [], |r| r.get(0),
    )?;
    if !meta {
        return Err(Error::Format);
    }
    let family: Option<i64> = conn
        .query_row(
            "SELECT value FROM meta WHERE key='format_version' AND typeof(value)='integer'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| Error::Format)?;
    match family {
        Some(4) if profile == Profile::V2 || has_v1_header(conn)? => {}
        Some(5..) => return Err(Error::NewerFormat),
        // A newly reserved V1 store can be reopened before its header is written.
        None if version == 1 && expected == Some(Profile::V1) && blank_v1(conn)? => {}
        _ => return Err(Error::Format),
    }
    check_shape(conn, profile)?;
    Ok(profile)
}

fn has_v1_header(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM meta WHERE key='user_keyset' AND typeof(value)='blob')
            AND EXISTS(SELECT 1 FROM meta WHERE key='vault_id' AND typeof(value)='blob'
                       AND length(value)=16)",
        [],
        |r| r.get(0),
    )?)
}

fn blank_v1(conn: &Connection) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT NOT EXISTS(SELECT 1 FROM meta)
           AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND rootpage>0
                AND name IN ('records','devices'))=2",
        [],
        |r| r.get(0),
    )?)
}

fn check_shape(conn: &Connection, profile: Profile) -> Result<()> {
    let (columns, required): (i64, i64) = conn.query_row(
        "SELECT count(*), count(*) FILTER (WHERE \"notnull\" AND dflt_value IS NULL AND hidden=0
           AND type = 'INTEGER')
         FROM pragma_table_xinfo('records')
         WHERE lower(name) IN ('sig_generation','key_epoch')",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let markers: i64 = conn.query_row(
        "SELECT count(*) FROM meta WHERE key IN ('signed_header_v2','sig_generation','sig_root')",
        [],
        |r| r.get(0),
    )?;
    match profile {
        Profile::V1 if columns == 0 && markers == 0 => Ok(()),
        Profile::V2 if required == 2 && markers == 3 => check_v2_tables(conn),
        _ => Err(Error::Format),
    }
}

fn check_v2_tables(conn: &Connection) -> Result<()> {
    // This profile has only its initial identity. Membership, revocation and
    // transition state require a reader that can verify and apply them.
    let valid: bool = conn.query_row(
        "SELECT (SELECT count(*) FROM meta)=8
           AND NOT EXISTS(SELECT 1 FROM meta WHERE key NOT IN
             ('format_version','vault_id','user_id','device_id','sig_root',
              'sig_generation','key_epoch','signed_header_v2'))
           AND NOT EXISTS(SELECT 1 FROM membership)
           AND NOT EXISTS(SELECT 1 FROM revocations)
           AND NOT EXISTS(SELECT 1 FROM log_frames)
           AND EXISTS(SELECT 1 FROM meta WHERE key='signed_header_v2' AND typeof(value)='blob'
                      AND length(value) BETWEEN 1 AND ?1)
           AND NOT EXISTS(SELECT 1 FROM sqlite_schema WHERE type IN ('trigger','view'))
           AND (SELECT count(*) FROM sqlite_schema WHERE type='table' AND rootpage>0
                AND name IN ('records','devices'))=2
           AND EXISTS(SELECT 1 FROM pragma_table_xinfo('meta') WHERE name='key' AND pk=1)
           AND (SELECT count(*) FROM pragma_table_xinfo('devices') WHERE type='BLOB'
                AND hidden=0 AND name IN ('id','verifying_key','cert'))=3
           AND (SELECT count(*) FROM pragma_table_xinfo('records') WHERE hidden=0 AND
                name IN ('seq','item_id','hlc_wall','hlc_counter','device_id','deleted',
                         'item_key','index_ct','secret_ct','signature'))=10
           AND EXISTS(SELECT 1 FROM pragma_index_list('records') WHERE origin='u')",
        [i64::try_from(v2::MAX_HEADER).map_err(|_| Error::Format)?],
        |r| r.get(0),
    )?;
    if !valid {
        return Err(Error::Format);
    }
    Ok(())
}

// Anchor relative names and symlinked parents before invoking a delivery callback.
// Keep the last component literal, including a dangling symlink or SQLite URI syntax.
fn destination(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(Error::Format)?;
    // Never install a vault where another connection can create its journal.
    // Staging files retain the reservation suffix right up to publication.
    let lower = name.as_encoded_bytes().to_ascii_lowercase();
    if std::iter::once(CREATING)
        .chain(JOURNALS)
        .any(|suffix| lower.ends_with(suffix.as_bytes()))
    {
        return Err(Error::Format);
    }
    if !path
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        return Err(Error::Format);
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent
        .canonicalize()
        .map_err(io_error("locate vault directory"))?
        .join(name))
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn vacant(destination: &Path, path: &Path) -> Result<()> {
    absent(destination, path)?;
    no_journals(destination, path)
}

fn no_journals(destination: &Path, path: &Path) -> Result<()> {
    for suffix in JOURNALS {
        absent(&sibling(destination, suffix), path)?;
    }
    Ok(())
}

fn absent(candidate: &Path, path: &Path) -> Result<()> {
    match fs::symlink_metadata(candidate) {
        Ok(_) => Err(Error::Exists(path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_error("check vault path")(e)),
    }
}

// Serialize competing kit deliveries. Publication itself is no-clobber, even
// against a writer that knows nothing about this reservation.
pub(super) struct Reservation(PathBuf);

impl Reservation {
    pub(super) fn new(destination: &Path, path: &Path) -> Result<Self> {
        let dir = sibling(destination, CREATING);
        let builder = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(builder, 0o700);
        builder.create(&dir).map_err(|e| reserve_error(path, e))?;
        Ok(Self(dir))
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

pub(super) fn reserve_error(path: &Path, source: io::Error) -> Error {
    if source.kind() == io::ErrorKind::AlreadyExists {
        Error::Exists(path.to_path_buf())
    } else {
        io_error("reserve new vault")(source)
    }
}

fn io_error(op: &'static str) -> impl FnOnce(io::Error) -> Error {
    move |source| Error::Io { op, source }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Vault, store::set_meta};
    use rusqlite::ErrorCode;
    use secrecy::SecretString;
    use std::time::Duration;

    type Test = std::result::Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn publication_cannot_replace_a_late_writer_and_failed_commit_publishes_nothing() -> Test {
        let id = v2::tests::sample_identity()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("new");
        let failure = Store::create_v2_checked(
            &path,
            |tx| {
                v2::initialize(tx, &id)?;
                tx.busy_timeout(Duration::ZERO)?;
                let other = Connection::open_with_flags(
                    tx.path().ok_or(Error::Format)?,
                    OpenFlags::SQLITE_OPEN_READ_ONLY,
                )?;
                other.execute_batch("BEGIN; SELECT * FROM devices")?;
                // Keep the read lock through COMMIT, then release it before the stage is removed.
                Ok(other)
            },
            |_, _| panic!("uncommitted database reached verification"),
        );
        assert!(
            matches!(failure, Err(Error::Storage(e)) if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy))
        );
        assert!(!path.exists());
        let lost = Store::create_v2_exclusive(&path, |tx| {
            v2::initialize(tx, &id)?;
            fs::write(&path, b"other").map_err(|source| Error::Io {
                op: "test writer",
                source,
            })?;
            Ok(())
        });
        assert!(matches!(lost, Err(Error::Exists(_))));
        assert_eq!(fs::read(&path)?, b"other");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn rejects_mixed_profiles_truncated_keys_and_ambiguous_device_rows() -> Test {
        let id = v2::tests::sample_identity()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v2");
        let store = Store::create_v2_exclusive(&path, |tx| v2::initialize(tx, &id))?;
        for change in [
            "UPDATE devices SET verifying_key=zeroblob(32)",
            "UPDATE devices SET cert=zeroblob(8193)",
            "UPDATE meta SET value=zeroblob(16385) WHERE key='signed_header_v2'",
            "UPDATE meta SET value=zeroblob(16) WHERE key='device_id'",
            "INSERT INTO devices SELECT zeroblob(16),verifying_key,cert FROM devices",
        ] {
            let tx = store.conn().unchecked_transaction()?;
            tx.execute(change, [])?;
            assert!(v2::identity(&tx).is_err(), "{change}");
        }
        drop(store);
        for change in [
            "PRAGMA user_version=1",
            "ALTER TABLE records RENAME COLUMN signature TO unexpected",
            "ALTER TABLE records DROP COLUMN sig_generation",
            "DELETE FROM meta WHERE key='signed_header_v2'",
            "INSERT INTO meta VALUES('user_keyset',zeroblob(1))",
            "CREATE TRIGGER unexpected AFTER INSERT ON records BEGIN DELETE FROM records; END",
        ] {
            let copy = dir.path().join("changed");
            fs::copy(&path, &copy)?;
            Connection::open(&copy)?.execute_batch(change)?;
            let before = fs::read(&copy)?;
            assert!(Store::inspect_profile(&copy).is_err(), "{change}");
            assert!(Store::open(&copy).is_err(), "{change}");
            assert!(Store::open_v2(&copy).is_err(), "{change}");
            assert_eq!(fs::read(&copy)?, before);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn legacy_creation_neither_adopts_nor_removes_a_replacement() -> Test {
        for success in [false, true] {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("reserved");
            let result = Store::create_exclusive(&path, |store| {
                drop(store);
                fs::rename(&path, dir.path().join("moved"))
                    .map_err(io_error("move reservation"))?;
                fs::write(&path, b"unrelated").map_err(io_error("write replacement"))?;
                if success { Ok(()) } else { Err(Error::Unlock) }
            });
            assert!(result.is_err());
            assert_eq!(fs::read(&path)?, b"unrelated");
        }
        Ok(())
    }

    #[test]
    fn inspecting_old_vaults_never_migrates_or_replaces_them() -> Test {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v1 # % vault");
        let (vault, _) = Vault::create_for_tests(&path, &SecretString::from("synthetic"))?;
        drop(vault);
        for version in [1, 0] {
            Connection::open(&path)?.pragma_update(None, "user_version", version)?;
            let bytes = fs::read(&path)?;
            #[cfg(unix)]
            fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o400))?;
            assert_eq!(Store::inspect_profile(&path)?, Profile::V1);
            assert!(matches!(Store::open_v2(&path), Err(Error::Format)));
            assert!(matches!(
                Store::create_v2_exclusive(&path, |_| panic!("delivered to an occupied path")),
                Err(Error::Exists(_))
            ));
            assert_eq!(fs::read(&path)?, bytes);
            #[cfg(unix)]
            fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            let store = Store::open(&path)?;
            let actual: i64 = store
                .conn()
                .query_row("PRAGMA user_version", [], |r| r.get(0))?;
            assert_eq!(actual, 1);
        }
        Ok(())
    }

    #[test]
    fn unknown_and_inconsistent_schemas_are_refused_before_configuration() -> Test {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("other");
        let mut conn = Connection::open(&path)?;
        migrate_v1(&mut conn)?;
        set_meta(&conn, "format_version", &4)?;
        // A look-alike SQLite file must not even switch journal mode on rejection.
        conn.execute_batch("PRAGMA user_version=0; PRAGMA journal_mode=WAL;")?;
        drop(conn);
        let before = fs::read(&path)?;
        assert!(Store::inspect_profile(&path).is_err());
        assert!(Store::open(&path).is_err());
        assert!(Store::open_v2(&path).is_err());
        assert_eq!(fs::read(&path)?, before);
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        for (schema, family) in [(2, 4), (3, 4), (-1, 4), (0, 3), (0, 5)] {
            let conn = Connection::open(&path)?;
            conn.pragma_update(None, "user_version", schema)?;
            set_meta(&conn, "format_version", &family)?;
            drop(conn);
            let before = fs::read(&path)?;
            assert!(Store::inspect_profile(&path).is_err());
            assert!(Store::open_v2(&path).is_err());
            let legacy = Store::open(&path);
            if schema > 1 || family > 4 {
                assert!(matches!(legacy, Err(Error::NewerFormat)));
            } else {
                assert!(matches!(legacy, Err(Error::Format)));
            }
            assert_eq!(fs::read(&path)?, before);
            assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        }
        Ok(())
    }

    #[test]
    fn invalid_paths_and_interrupted_creation_leave_other_files_alone() -> Test {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("missing");
        for bad in [&path, dir.path(), &dir.path().join("absent/f")] {
            assert!(Store::inspect_profile(bad).is_err());
            assert!(Store::open_v2(bad).is_err());
            assert!(Store::open(bad).is_err());
        }
        assert!(!path.exists());
        let interrupted = Store::create_v2_exclusive(&path, |conn| {
            assert!(!path.exists());
            set_meta(conn, "partial", &1)?;
            assert!(matches!(
                Store::create_v2_exclusive(&path, |_| panic!("second delivery")),
                Err(Error::Exists(_))
            ));
            Err(Error::Unlock)
        });
        assert!(matches!(interrupted, Err(Error::Unlock)));
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);

        let other = sibling(&path, "-journal");
        fs::write(&other, b"unrelated")?;
        assert!(matches!(
            Store::create_v2_exclusive(&path, |_| panic!("orphaned journal")),
            Err(Error::Exists(_))
        ));
        assert_eq!(fs::read(other)?, b"unrelated");
        assert!(!path.exists());
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&path, &link)?;
            assert!(matches!(Store::create(&link), Err(Error::Exists(_))));
            assert!(matches!(
                Store::create_v2_exclusive(&link, |_| panic!("followed link")),
                Err(Error::Exists(_))
            ));
            assert_eq!(fs::read_link(link)?, path);
            assert!(!path.exists());
        }
        Ok(())
    }
}
