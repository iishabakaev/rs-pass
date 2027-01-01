//! Existing schema probes that never call the store's open-and-migrate path.

use std::fmt;

use rusqlite::{Connection, OpenFlags};

use super::{SqliteTarget, sqlite_target};

#[derive(Debug)]
pub(crate) enum MigrationVersion {
    Known(u64),
    Unavailable(&'static str),
}

impl fmt::Display for MigrationVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Known(version) => write!(f, "{version}"),
            Self::Unavailable(reason) => write!(f, "unavailable ({reason})"),
        }
    }
}

pub(crate) async fn migration_version(url: &str) -> MigrationVersion {
    if url.starts_with("postgres://") || url.starts_with("postgresql://") {
        #[cfg(feature = "postgres")]
        return match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            super::postgres::Postgres::migration_version(url),
        )
        .await
        {
            Ok(Ok(version)) => MigrationVersion::Known(version),
            Ok(Err(_)) => MigrationVersion::Unavailable("database probe failed"),
            Err(_) => MigrationVersion::Unavailable("database probe timed out"),
        };
        #[cfg(not(feature = "postgres"))]
        return MigrationVersion::Unavailable("postgres support not built in");
    }
    let path = match sqlite_target(url) {
        Ok(SqliteTarget::File(path)) => path,
        Ok(SqliteTarget::Memory) => return MigrationVersion::Unavailable("in-memory database"),
        Err(_) => return MigrationVersion::Unavailable("unsupported database target"),
    };
    tokio::task::spawn_blocking(move || {
        match std::fs::metadata(&path) {
            Ok(metadata) if metadata.is_file() => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return MigrationVersion::Unavailable("database missing");
            }
            _ => return MigrationVersion::Unavailable("database probe failed"),
        }
        match sqlite_version(&path) {
            Ok(version) => MigrationVersion::Known(version),
            Err(_) => MigrationVersion::Unavailable("database probe failed"),
        }
    })
    .await
    .unwrap_or(MigrationVersion::Unavailable("database probe failed"))
}

fn sqlite_version(path: &std::path::Path) -> anyhow::Result<u64> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    connection.busy_timeout(std::time::Duration::from_millis(250))?;
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    Ok(u64::try_from(version)?)
}
