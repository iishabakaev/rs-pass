//! Local outbox and authenticated replica snapshots independent of item history.

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::Transport;
use rs_pass_sync_proto::{
    DeviceCert,
    activity::ActivityPacket,
    membership::{Role, Roster},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior};
use secrecy::ExposeSecret as _;

use super::{ActivityEntry, ActivityRow, LIMIT};
use crate::{Error, Result, Vault, store::set_meta};

pub(super) const DIRTY: &str = "human.activity.dirty";
const FLOOR: &str = "human.activity.version";
const MAX_DEVICES: u16 = 256;

fn key(device: DeviceId) -> String {
    format!("human.activity.packet.{device}")
}

pub(crate) fn packet(conn: &Connection, device: DeviceId) -> rusqlite::Result<Option<Vec<u8>>> {
    conn.query_row(
        "SELECT value FROM meta WHERE key=?1",
        [key(device)],
        |row| row.get(0),
    )
    .optional()
}

#[derive(Debug, Default)]
pub(crate) struct Exchange {
    observed_own: Option<Vec<u8>>,
    received: Vec<Vec<u8>>,
}

pub(crate) fn exchange(
    transport: &dyn Transport,
    vault: VaultId,
    roster: &Roster,
    cert: &DeviceCert,
    outgoing: Option<&[u8]>,
) -> Exchange {
    let own = cert.device_id;
    if let Some(bytes) = outgoing {
        let _ = transport
            .publish_activity(own, roster, bytes)
            .inspect_err(|_| warn());
    }
    let observed_own = transport
        .read_activity(own, roster)
        .ok()
        .flatten()
        .filter(|bytes| {
            ActivityPacket::decode(bytes)
                .is_ok_and(|packet| packet.cert() == cert && packet.vault() == vault)
        });
    let received = if ActivityPacket::actor(cert, roster).is_ok_and(|m| m.role == Role::Owner) {
        transport
            .devices()
            .unwrap_or_default()
            .into_iter()
            .filter(|&device| device != own)
            .take(usize::from(MAX_DEVICES))
            .filter_map(|device| {
                transport
                    .read_activity(device, roster)
                    .inspect_err(|_| warn())
                    .ok()
                    .flatten()
            })
            .collect()
    } else {
        Vec::new()
    };
    Exchange {
        observed_own,
        received,
    }
}

fn warn() {
    tracing::warn!(
        code = "RSP-ACTIVITY-SYNC",
        "human activity exchange incomplete"
    );
}

impl Vault {
    pub(crate) fn activity_outgoing(&self, roster: Option<&Roster>) -> Option<Vec<u8>> {
        roster.and_then(|r| {
            self.prepare_activity(r)
                .inspect_err(|_| warn())
                .ok()
                .flatten()
        })
    }

    fn prepare_activity(&self, roster: &Roster) -> Result<Option<Vec<u8>>> {
        self.check_travel()?;
        let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
        let local = self.read_activity()?;
        if local.is_empty() {
            return Ok(None);
        }
        let cert = self.own_cert()?;
        if self.revocations()?.contains_key(&cert.device_id) {
            return Err(Error::Revoked);
        }
        let previous = packet(&tx, cert.device_id)?;
        let known: i64 = self.store.meta(FLOOR)?.unwrap_or_default();
        let version = previous
            .as_ref()
            .and_then(|b| ActivityPacket::decode(b).ok());
        let dirty = self.store.meta::<bool>(DIRTY)?.unwrap_or(true);
        if !dirty
            && version.as_ref().is_some_and(|p| {
                p.version() >= known && p.cert() == &cert && p.verify(self.id(), roster).is_ok()
            })
        {
            return Ok(previous);
        }
        let version = known
            .max(version.map_or(0, |p| p.version()))
            .checked_add(1)
            .ok_or(Error::Format)?
            .max(crate::session::now().0);
        let payload = minicbor::to_vec(local).map_err(|_| Error::Format)?;
        let bytes = ActivityPacket::seal(
            self.id(),
            version,
            &cert,
            &self.keys.device,
            roster,
            &payload,
        )?;
        set_meta(&tx, &key(cert.device_id), &bytes)?;
        set_meta(&tx, DIRTY, &false)?;
        tx.commit()?;
        Ok(Some(bytes))
    }

    pub(crate) fn accept_activity(&self, exchange: Exchange) {
        if self.apply_activity(exchange).is_err() {
            warn();
        }
    }

    fn apply_activity(&self, exchange: Exchange) -> Result<()> {
        self.check_travel()?;
        let Some(roster) = self.roster()? else {
            return Ok(());
        };
        let tx = Transaction::new_unchecked(self.store.conn(), TransactionBehavior::Immediate)?;
        if let Some(bytes) = exchange.observed_own {
            self.repair_activity_version(&tx, &bytes)?;
        }
        if self.my_role()? == Some(Role::Owner) {
            let revoked = self.revocations()?;
            for bytes in exchange.received {
                let Ok(incoming) = ActivityPacket::decode(&bytes) else {
                    continue;
                };
                let device = incoming.cert().device_id;
                if device == self.author.device
                    || revoked.contains_key(&device)
                    || incoming.verify(self.id(), &roster).is_err()
                    || self.open_packet(&incoming, &roster).is_err()
                {
                    continue;
                }
                if self.devices.get(&device) != Some(&incoming.cert().device_key) {
                    continue;
                }
                let pin = format!("human.activity.pin.{device}");
                let previous: i64 = self.store.meta(&pin)?.unwrap_or_default();
                if incoming.version() > previous {
                    set_meta(&tx, &key(device), &bytes)?;
                    set_meta(&tx, &pin, &incoming.version())?;
                }
            }
            tx.execute(
                "DELETE FROM meta WHERE key IN (
                   SELECT key FROM meta WHERE key GLOB 'human.activity.packet.*' AND key != ?1
                   ORDER BY key LIMIT -1 OFFSET ?2
                 )",
                rusqlite::params![key(self.author.device), i64::from(MAX_DEVICES)],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    fn repair_activity_version(&self, tx: &Connection, raw: &[u8]) -> Result<()> {
        let peer = ActivityPacket::decode(raw)?;
        let local = packet(tx, self.author.device)?;
        let local_version = local
            .as_ref()
            .and_then(|b| ActivityPacket::decode(b).ok())
            .map_or(0, |p| p.version());
        let highest: i64 = self.store.meta(FLOOR)?.unwrap_or_default();
        if peer.version() > highest {
            set_meta(tx, FLOOR, &peer.version())?;
        }
        if peer.version() >= local_version && local.as_deref().is_some_and(|bytes| bytes != raw) {
            set_meta(tx, DIRTY, &true)?;
        }
        Ok(())
    }

    fn open_packet(&self, packet: &ActivityPacket, roster: &Roster) -> Result<Vec<ActivityEntry>> {
        let plaintext = packet.open(self.id(), roster, &self.header.user_id(), &self.keys.user)?;
        let rows: Vec<ActivityEntry> =
            minicbor::decode(plaintext.expose_secret()).map_err(|_| Error::Format)?;
        if rows.len() > LIMIT {
            return Err(Error::Format);
        }
        Ok(rows)
    }

    pub(super) fn shared_activity(&self, roster: &Roster) -> Result<Vec<ActivityRow>> {
        let revoked = self.revocations()?;
        let mut stmt = self.store.conn().prepare(
            "SELECT value FROM meta WHERE key GLOB 'human.activity.packet.*' AND key != ?1",
        )?;
        let packets = stmt.query_map([key(self.author.device)], |r| r.get::<_, Vec<u8>>(0))?;
        let mut rows = Vec::new();
        for packet in packets {
            let Ok(packet) = ActivityPacket::decode(&packet?) else {
                continue;
            };
            let device = packet.cert().device_id;
            if revoked.contains_key(&device) {
                continue;
            }
            let Ok(actor) = ActivityPacket::actor(packet.cert(), roster) else {
                continue;
            };
            let Ok(events) = self.open_packet(&packet, roster) else {
                continue;
            };
            let member = actor.key.safety_number();
            rows.extend(events.into_iter().map(|event| ActivityRow {
                event,
                device,
                member: Some(member.clone()),
            }));
        }
        Ok(rows)
    }
}
