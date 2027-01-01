use std::path::PathBuf;

use deadpool::Runtime;
use deadpool::managed::{self, Manager, Metrics, RecycleError};
use deadpool_sync::SyncWrapper;
use rusqlite::{Connection, OpenFlags};

use super::BUSY_TIMEOUT;

const READERS: usize = 8;

pub(super) type Pool = managed::Pool<ReadConnections>;

#[derive(Debug)]
pub(super) struct ReadConnections(PathBuf);

impl Manager for ReadConnections {
    type Type = SyncWrapper<Connection>;
    type Error = rusqlite::Error;

    async fn create(&self) -> Result<Self::Type, Self::Error> {
        let path = self.0.clone();
        SyncWrapper::new(Runtime::Tokio1, move || {
            let flags = OpenFlags::default()
                .difference(OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE)
                | OpenFlags::SQLITE_OPEN_READ_ONLY;
            let conn = Connection::open_with_flags(path, flags)?;
            conn.busy_timeout(BUSY_TIMEOUT)?;
            conn.pragma_update(None, "query_only", true)?;
            Ok(conn)
        })
        .await
    }

    async fn recycle(
        &self,
        conn: &mut Self::Type,
        _: &Metrics,
    ) -> managed::RecycleResult<Self::Error> {
        if conn.is_mutex_poisoned() {
            return Err(RecycleError::message("SQLite read connection poisoned"));
        }
        // A cancelled lease can leave its blocking query running. Wait on the same mutex
        // before handing out the connection again.
        conn.interact(|conn| conn.query_row("SELECT 1", [], |_| Ok(())))
            .await
            .map_err(|err| RecycleError::message(err.to_string()))??;
        Ok(())
    }
}

pub(super) fn pool(path: PathBuf) -> Result<Pool, managed::BuildError> {
    Pool::builder(ReadConnections(path))
        .max_size(READERS)
        .runtime(Runtime::Tokio1)
        .build()
}
