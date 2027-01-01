//! Local, single-device V2 storage. SQL columns are untrusted until the caller
//! authenticates the header and certificate in the pinned scope. The protocol
//! verifies each stored revision before it reaches the caller.

use rs_pass_crypto::{
    SEAL_OVERHEAD,
    signature_v2::{Signature, VerifyingKey},
};
use rs_pass_model::{DeviceId, ItemId, Record};
use rs_pass_sync_proto::v2::{
    CertifiedDevice, DeviceCert, MAX_CERT, MAX_RECORD, Scope as SigningScope, SignedRevision,
    VerifiedRevision,
};
use rusqlite::{Connection, Row, TransactionBehavior, params, types::FromSql};

use super::{Store, hlc_columns, hlc_from, profile};
use crate::{Error, Result};

pub(crate) const MAX_HEADER: usize = 16 * 1024;

/// Plaintext lookup fields and original, signed packets. The scope read here
/// must match the independent pin, including the root and generation.
#[derive(PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) scope: SigningScope,
    pub(crate) owner: [u8; 16],
    pub(crate) device: DeviceId,
    pub(crate) key_epoch: u32,
    pub(crate) signed_header: Vec<u8>,
    pub(crate) verifying_key: VerifyingKey,
    pub(crate) cert: Vec<u8>,
}

impl Identity {
    fn check(&self) -> Result<DeviceCert> {
        if self.key_epoch == 0 || !(1..=MAX_HEADER).contains(&self.signed_header.len()) {
            return Err(Error::Format);
        }
        let cert = DeviceCert::from_cbor(&self.cert, &self.scope)?;
        if cert.device_id() != self.device
            || cert.owner() != self.owner
            || cert.device_key() != &self.verifying_key
        {
            return Err(Error::Format);
        }
        Ok(cert)
    }
}

/// Write once, in the creation transaction. A second identity is never an upsert.
pub(crate) fn initialize(conn: &Connection, id: &Identity) -> Result<()> {
    id.check()?;
    if conn.is_autocommit()
        || conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != 2
    {
        return Err(Error::Format);
    }
    conn.execute(
        "INSERT INTO meta(key,value) VALUES
         ('vault_id',?1), ('user_id',?2), ('device_id',?3), ('sig_root',?4),
         ('sig_generation',?5), ('key_epoch',?6), ('signed_header_v2',?7)",
        params![
            id.scope.vault_id().as_bytes(),
            id.owner,
            id.device.as_bytes(),
            id.scope.root(),
            sql_integer(id.scope.generation())?,
            id.key_epoch,
            id.signed_header,
        ],
    )?;
    conn.execute(
        "INSERT INTO devices(id, verifying_key, cert) VALUES (?1,?2,?3)",
        params![
            id.device.as_bytes(),
            id.verifying_key.as_bytes().as_slice(),
            id.cert
        ],
    )?;
    Ok(())
}

fn sql_integer(value: impl TryInto<i64>) -> Result<i64> {
    value.try_into().map_err(|_| Error::Format)
}

// SQLite can answer length(BLOB) without materializing the value. Only read
// bounded BLOBs, and never rely on affinity to coerce text into bytes or numbers.
fn meta_blob<T: FromSql>(conn: &Connection, key: &str, max: usize) -> Result<T> {
    conn.prepare_cached(
        "SELECT value FROM meta WHERE key=?1 AND typeof(value)='blob' AND length(value) BETWEEN 1 AND ?2",
    )?.query_row(params![key, sql_integer(max)?], |r| r.get(0)).map_err(|_| Error::Format)
}

fn number<T: TryFrom<i64>>(conn: &Connection, key: &str) -> Result<T> {
    let value: i64 = conn
        .prepare_cached(
            "SELECT value FROM meta WHERE key=?1 AND typeof(value)='integer' AND value>0",
        )?
        .query_row([key], |r| r.get(0))
        .map_err(|_| Error::Format)?;
    T::try_from(value).map_err(|_| Error::Format)
}

/// Exactly one device belongs to this local profile. Neither a missing row
/// nor additional, unchecked devices can be silently ignored.
pub(crate) fn identity(conn: &Connection) -> Result<Identity> {
    read_identity(conn).map(|(id, _)| id)
}

fn read_identity(conn: &Connection) -> Result<(Identity, DeviceCert)> {
    let mut stmt = conn.prepare_cached(
        "SELECT CASE WHEN typeof(id)='blob' AND length(id)=16 THEN id END,
                CASE WHEN typeof(verifying_key)='blob' AND length(verifying_key)=?1 THEN verifying_key END,
                CASE WHEN typeof(cert)='blob' AND length(cert) BETWEEN 1 AND ?2 THEN cert END
         FROM devices LIMIT 2",
    )?;
    let mut rows = stmt.query([sql_integer(VerifyingKey::LEN)?, sql_integer(MAX_CERT)?])?;
    let row = rows.next()?.ok_or(Error::Format)?;
    let device = DeviceId::from_bytes(row.get(0).map_err(|_| Error::Format)?);
    let id = Identity {
        scope: SigningScope::from_pin(
            rs_pass_model::VaultId::from_bytes(meta_blob(conn, "vault_id", 16)?),
            meta_blob(conn, "sig_root", 32)?,
            number(conn, "sig_generation")?,
        )?,
        owner: meta_blob(conn, "user_id", 16)?,
        device,
        key_epoch: number(conn, "key_epoch")?,
        signed_header: meta_blob(conn, "signed_header_v2", MAX_HEADER)?,
        verifying_key: VerifyingKey::from_bytes(blob(row, 1)?)?,
        cert: blob(row, 2)?.to_vec(),
    };
    if device != DeviceId::from_bytes(meta_blob(conn, "device_id", 16)?) || rows.next()?.is_some() {
        return Err(Error::Format);
    }
    let cert = id.check()?;
    Ok((id, cert))
}

impl Store {
    /// Recheck the exact unlocked identity under the writer lock. Only return
    /// the caller's new session state after COMMIT has succeeded.
    pub(crate) fn write_v2<T>(
        &mut self,
        expected: &Identity,
        prepare: impl FnOnce(&Connection) -> Result<(VerifiedRevision, T)>,
    ) -> Result<T> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        profile::check_v2(&tx)?;
        let (current, cert) = read_identity(&tx)?;
        if current != *expected {
            return Err(Error::Format);
        }
        let (revision, value) = prepare(&tx)?;
        if revision.cert_digest() != cert.packet_digest()? {
            return Err(Error::Integrity(revision.record().id));
        }
        insert(&tx, expected, &revision)?;
        tx.commit()?;
        Ok(value)
    }
}

/// Keep every signed revision. A conflict at the same clock is an error.
pub(crate) fn insert(
    conn: &Connection,
    expected: &Identity,
    signed: &VerifiedRevision,
) -> Result<()> {
    let record = signed.record();
    let (wall, counter) = hlc_columns(record.hlc)?;
    if signed.scope() != &expected.scope
        || signed.epoch() != expected.key_epoch
        || record.device != expected.device
        || !valid_ciphertexts(
            record.deleted,
            &record.item_key,
            &record.index,
            &record.secret,
        )
    {
        return Err(Error::Format);
    }
    let inserted = conn
        .prepare_cached(
            "INSERT OR ABORT INTO records (item_id, hlc_wall, hlc_counter, device_id, deleted,
                item_key, index_ct, secret_ct, signature, sig_generation, key_epoch)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
        )?
        .execute(params![
            record.id.as_bytes(),
            wall,
            counter,
            record.device.as_bytes(),
            record.deleted,
            record.item_key,
            record.index,
            record.secret,
            signed.signature().as_bytes().as_slice(),
            sql_integer(signed.scope().generation())?,
            signed.epoch(),
        ])?;
    if inserted != 1 {
        return Err(Error::Format);
    }
    Ok(())
}

// A malformed row must fail the scan, never disappear behind a WHERE length filter.
macro_rules! select_revisions {
    ($filter:literal) => {
        concat!(
            "SELECT CASE WHEN typeof(item_id)='blob' AND length(item_id)=16 THEN item_id END,
                    CASE WHEN typeof(hlc_wall)='integer' THEN hlc_wall END,
                    CASE WHEN typeof(hlc_counter)='integer' THEN hlc_counter END,
                    CASE WHEN typeof(device_id)='blob' AND length(device_id)=16 THEN device_id END,
                    CASE WHEN typeof(deleted)='integer' THEN deleted END,
                    CASE WHEN typeof(item_key)='blob' AND length(item_key)<=?1 THEN item_key END,
                    CASE WHEN typeof(index_ct)='blob' AND length(index_ct)<=?2 THEN index_ct END,
                    CASE WHEN typeof(secret_ct)='blob' AND length(secret_ct)<=?2 THEN secret_ct END,
                    CASE WHEN typeof(signature)='blob' AND length(signature)=?3 THEN signature END,
                    CASE WHEN typeof(sig_generation)='integer' THEN sig_generation END,
                    CASE WHEN typeof(key_epoch)='integer' THEN key_epoch END
             FROM records ", $filter,
            " ORDER BY item_id DESC, hlc_wall DESC, hlc_counter DESC, device_id DESC"
        )
    };
}

/// Stream verified revisions, newest first within each item. A caller building
/// an index must discard the whole result if a later row fails.
pub(crate) fn revisions(
    conn: &Connection,
    id: &Identity,
    author: &CertifiedDevice,
    item: Option<ItemId>,
    mut visit: impl FnMut(VerifiedRevision) -> Result<()>,
) -> Result<()> {
    // Inside write_v2 the caller already holds an IMMEDIATE transaction.
    let _snapshot = conn
        .is_autocommit()
        .then(|| conn.unchecked_transaction())
        .transpose()?;
    profile::check_v2(conn)?;
    if identity(conn)? != *id || author.to_cbor()? != id.cert {
        return Err(Error::Format);
    }
    let sql = if item.is_some() {
        select_revisions!("WHERE item_id=?4")
    } else {
        select_revisions!("")
    };
    let mut stmt = conn.prepare_cached(sql)?;
    let key = sql_integer(WRAPPED_KEY)?;
    let record = sql_integer(MAX_RECORD)?;
    let sig = sql_integer(Signature::LEN)?;
    let mut rows = if let Some(item) = item {
        stmt.query(params![key, record, sig, item.as_bytes()])?
    } else {
        stmt.query([key, record, sig])?
    };
    while let Some(row) = rows.next()? {
        let item = ItemId::from_bytes(row.get(0).map_err(|_| Error::Format)?);
        let signed = revision(row, id, item).map_err(|_| Error::Integrity(item))?;
        let verified = signed
            .verify(&id.scope, id.key_epoch, author)
            .map_err(|_| Error::Integrity(item))?;
        visit(verified)?;
    }
    Ok(())
}

const WRAPPED_KEY: usize = SEAL_OVERHEAD + 32;

fn valid_ciphertexts(deleted: bool, key: &[u8], index: &[u8], secret: &[u8]) -> bool {
    if deleted {
        key.is_empty() && index.is_empty() && secret.is_empty()
    } else {
        key.len() == WRAPPED_KEY && index.len() > SEAL_OVERHEAD && secret.len() > SEAL_OVERHEAD
    }
}

fn blob<'a>(row: &'a Row<'_>, column: usize) -> Result<&'a [u8]> {
    row.get_ref(column)?.as_blob().map_err(|_| Error::Format)
}

fn revision(row: &Row<'_>, id: &Identity, item: ItemId) -> Result<SignedRevision> {
    let mut record = Record {
        id: item,
        vault_id: id.scope.vault_id(),
        hlc: hlc_from(row.get(1)?, row.get(2)?)?,
        device: DeviceId::from_bytes(row.get(3)?),
        deleted: match row.get::<_, i64>(4)? {
            0 => false,
            1 => true,
            _ => return Err(Error::Format),
        },
        item_key: vec![],
        index: vec![],
        secret: vec![],
    };
    if record.device != id.device
        || row.get::<_, i64>(9)? != sql_integer(id.scope.generation())?
        || row.get::<_, u32>(10)? != id.key_epoch
    {
        return Err(Error::Format);
    }
    let (key, index, secret) = (blob(row, 5)?, blob(row, 6)?, blob(row, 7)?);
    let signature = blob(row, 8)?;
    // Replace each empty bstr's one-byte prefix with its actual encoded length.
    let size = minicbor::len(&record)
        + [key, index, secret]
            .iter()
            .map(|bytes| bytes.len() + minicbor::len(bytes.len()) - 1)
            .sum::<usize>();
    if size > MAX_RECORD || !valid_ciphertexts(record.deleted, key, index, secret) {
        return Err(Error::Format);
    }
    record.item_key = key.to_vec();
    record.index = index.to_vec();
    record.secret = secret.to_vec();
    Ok(SignedRevision::from_parts(
        &id.scope,
        id.key_epoch,
        record,
        signature,
    )?)
}

#[cfg(test)]
pub(super) mod tests {
    use std::{fs, time::Duration};

    use rs_pass_crypto::{
        Purpose,
        signature_v2::{SignerId, SigningKey},
    };
    use rs_pass_model::{Hlc, Timestamp, VaultId};
    use rs_pass_sync_proto::DeviceLabel;
    use rusqlite::{ErrorCode, OpenFlags};

    use super::*;
    use crate::store::Profile;

    type Test = std::result::Result<(), Box<dyn std::error::Error>>;

    struct Fixture {
        id: Identity,
        key: SigningKey,
        author: CertifiedDevice,
        issuer: SigningKey,
    }

    pub(in crate::store) fn sample_identity() -> Result<Identity> {
        Fixture::new().map(|fx| fx.id)
    }

    impl Fixture {
        fn new() -> Result<Self> {
            let device = DeviceId::new_random();
            let owner = [1; 16];
            let issuer = SigningKey::generate(SignerId::User(owner))?;
            let key = SigningKey::generate(SignerId::Device(*device.as_bytes()))?;
            let verifying_key = key.verifying_key();
            let scope = SigningScope::from_pin(VaultId::new_random(), [2; 32], 3)?;
            let cert = DeviceCert::issue(
                &scope,
                (owner, &issuer),
                device,
                &verifying_key,
                Timestamp(1),
                DeviceLabel::this_platform(None),
                None,
            )?;
            let author = cert.verify(&scope, owner, &issuer.verifying_key())?;
            // The higher layer defines the contents of this opaque packet.
            let body = b"synthetic header";
            let sig = issuer.sign(Purpose::VaultHeader, body)?;
            let body: &minicbor::bytes::ByteSlice = body.as_slice().into();
            let signature: &minicbor::bytes::ByteSlice = sig.as_bytes().as_slice().into();
            let signed_header = minicbor::to_vec((body, signature)).map_err(|_| Error::Format)?;
            let id = Identity {
                scope,
                owner,
                device,
                key_epoch: 7,
                signed_header,
                verifying_key,
                cert: cert.to_cbor()?,
            };
            Ok(Self {
                id,
                key,
                author,
                issuer,
            })
        }

        fn signed(&self, item: ItemId, wall: u64, deleted: bool) -> Result<VerifiedRevision> {
            let record = Record {
                id: item,
                vault_id: self.id.scope.vault_id(),
                hlc: Hlc::new(wall, 1),
                device: self.id.device,
                deleted,
                item_key: vec![1; if deleted { 0 } else { WRAPPED_KEY }],
                index: vec![2; if deleted { 0 } else { 280 }],
                secret: vec![3; if deleted { 0 } else { 100 }],
            };
            Ok(SignedRevision::sign(
                &self.id.scope,
                self.id.key_epoch,
                &self.author,
                &self.key,
                record,
            )?
            .verify(&self.id.scope, self.id.key_epoch, &self.author)?)
        }
    }

    #[test]
    fn exact_packets_survive_reopen_and_legacy_access_is_refused() -> Test {
        let fx = Fixture::new()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("v2");
        let mut store = Store::create_v2_exclusive(&path, |tx| initialize(tx, &fx.id))?;
        let item = ItemId::new_random();
        let before = fx.signed(item, 1, false)?;
        let after = fx.signed(item, 2, true)?;
        for signed in [&before, &after] {
            store.write_v2(&fx.id, |_| Ok((signed.clone(), ())))?;
        }
        assert!(
            store
                .write_v2(&fx.id, |_| Ok((before.clone(), ())))
                .is_err()
        );
        drop(store);

        let bytes = fs::read(&path)?;
        assert_eq!(Store::inspect_profile(&path)?, Profile::V2);
        assert!(matches!(Store::open(&path), Err(Error::NewerFormat)));
        assert!(matches!(Store::create(&path), Err(Error::Exists(_))));
        assert_eq!(fs::read(&path)?, bytes);
        let reopened = Store::open_v2(&path)?;
        let id = identity(reopened.conn())?;
        assert!(id == fx.id);
        let expected = [after.to_cbor()?, before.to_cbor()?];
        for filter in [None, Some(item)] {
            let mut found = Vec::new();
            revisions(reopened.conn(), &id, &fx.author, filter, |row| {
                found.push(row.to_cbor()?);
                Ok(())
            })?;
            assert_eq!(found, expected);
        }
        Ok(())
    }

    #[test]
    fn busy_commit_rolls_back_before_retry_and_rechecks_identity() -> Test {
        let fx = Fixture::new()?;
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("busy");
        let mut store = Store::create_v2_exclusive(&path, |tx| initialize(tx, &fx.id))?;
        store.conn().busy_timeout(Duration::ZERO)?;
        let signed = fx.signed(ItemId::new_random(), 1, false)?;
        let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        reader.execute_batch("BEGIN; SELECT * FROM records")?;
        let error = store.write_v2(&fx.id, |_| Ok((signed.clone(), ())));
        assert!(
            matches!(error, Err(Error::Storage(e)) if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy))
        );
        assert!(store.conn().is_autocommit());
        reader.execute_batch("ROLLBACK")?;
        store.write_v2(&fx.id, |_| Ok((signed, ())))?;
        let count: i64 = reader.query_row("SELECT count(*) FROM records", [], |r| r.get(0))?;
        assert_eq!(count, 1);
        store
            .conn()
            .execute("UPDATE meta SET value=8 WHERE key='key_epoch'", [])?;
        let refused = store.write_v2::<()>(&fx.id, |_| panic!("used stale keys"));
        assert!(matches!(refused, Err(Error::Format)));
        Ok(())
    }

    #[test]
    fn a_reissued_certificate_with_the_same_device_and_key_cannot_authorize_a_write() -> Test {
        let mut fx = Fixture::new()?;
        let dir = tempfile::tempdir()?;
        let mut store =
            Store::create_v2_exclusive(&dir.path().join("v2"), |tx| initialize(tx, &fx.id))?;
        let cert = DeviceCert::issue(
            &fx.id.scope,
            (fx.id.owner, &fx.issuer),
            fx.id.device,
            &fx.id.verifying_key,
            Timestamp(2),
            DeviceLabel::this_platform(None),
            None,
        )?;
        fx.author = cert.verify(&fx.id.scope, fx.id.owner, &fx.issuer.verifying_key())?;
        let item = ItemId::new_random();
        let signed = fx.signed(item, 1, false)?;
        let result = store.write_v2(&fx.id, |_| Ok((signed, ())));
        assert!(matches!(result, Err(Error::Integrity(id)) if id == item));
        assert_eq!(
            store
                .conn()
                .query_row("SELECT count(*) FROM records", [], |r| r.get::<_, i64>(0))?,
            0
        );
        Ok(())
    }

    #[test]
    fn record_limit_includes_cbor_prefixes_and_metadata() -> Test {
        let fx = Fixture::new()?;
        let dir = tempfile::tempdir()?;
        let mut store =
            Store::create_v2_exclusive(&dir.path().join("v2"), |tx| initialize(tx, &fx.id))?;
        let mut record = fx.signed(ItemId::new_random(), 1, false)?.record().clone();
        record.secret.resize(MAX_RECORD, 0);
        let overhead = minicbor::len(&record) - MAX_RECORD;
        record.secret.truncate(MAX_RECORD - overhead);
        let scope = &fx.id.scope;
        let epoch = fx.id.key_epoch;
        let signed = SignedRevision::sign(scope, epoch, &fx.author, &fx.key, record)?
            .verify(scope, epoch, &fx.author)?;
        store.write_v2(&fx.id, |_| Ok((signed, ())))?;
        let mut size = 0;
        revisions(store.conn(), &fx.id, &fx.author, None, |row| {
            size = minicbor::len(row.record());
            Ok(())
        })?;
        assert_eq!(size, MAX_RECORD);
        store.conn().execute(
            "UPDATE records SET secret_ct=zeroblob(length(secret_ct)+1)",
            [],
        )?;
        let result = revisions(store.conn(), &fx.id, &fx.author, None, |_| {
            panic!("oversized")
        });
        assert!(matches!(result, Err(Error::Integrity(_))));
        Ok(())
    }

    #[test]
    fn malformed_or_modified_rows_cannot_pass_as_verified_revisions() -> Test {
        let fx = Fixture::new()?;
        let dir = tempfile::tempdir()?;
        let mut store =
            Store::create_v2_exclusive(&dir.path().join("v2"), |tx| initialize(tx, &fx.id))?;
        let item = ItemId::new_random();
        store.write_v2(&fx.id, |_| Ok((fx.signed(item, 1, false)?, ())))?;
        for change in [
            "UPDATE records SET signature=zeroblob(64)",
            "UPDATE records SET sig_generation=4",
            "UPDATE records SET key_epoch=6",
            "UPDATE records SET deleted=2",
            "UPDATE records SET deleted=1",
            "UPDATE records SET hlc_counter=4294967296",
            "UPDATE records SET index_ct=zeroblob(15728641)",
            "UPDATE records SET secret_ct=zeroblob(100)",
            "UPDATE records SET device_id=zeroblob(16)",
        ] {
            let tx = store.conn().unchecked_transaction()?;
            tx.execute(change, [])?;
            let result = revisions(&tx, &fx.id, &fx.author, None, |_| {
                panic!("accepted changed row");
            });
            assert!(
                matches!(result, Err(Error::Integrity(id)) if id == item),
                "{change}"
            );
        }
        Ok(())
    }
}
