//! Access audit as the owner sees it: server entries with members and titles resolved
//! locally (`docs/tech/machine-secrets.md` § Access audit).

use rs_pass_model::{DeviceId, ItemId, Timestamp};

use crate::{Error, Result, Vault};

/// Who read, as far as this device knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reader {
    /// This account (any of its devices).
    You,
    /// Service account created or added here, by local name.
    Service(String),
    /// Another member, by safety number.
    Member(String),
    /// Not in the membership known here (removed and pruned, or not synced yet).
    Unknown,
}

impl std::fmt::Display for Reader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::You => f.write_str("you"),
            Self::Service(name) => write!(f, "service account {name}"),
            Self::Member(number) => f.write_str(number),
            Self::Unknown => f.write_str("unknown member"),
        }
    }
}

/// One read of the vault by a member device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub at: Timestamp,
    pub device: DeviceId,
    pub reader: Reader,
    pub ip: String,
    /// Items in the frames served, with titles where this vault still has the item.
    pub items: Vec<(ItemId, Option<String>)>,
}

impl Vault {
    /// Reads of this vault recorded by the sync server since `after` (owners only).
    ///
    /// # Errors
    /// [`Error::NotAttached`] without a server; the server refuses non-owners (`403`).
    pub fn audit(&self, after: Timestamp, limit: u32) -> Result<Vec<AuditRecord>> {
        let server = self.sync_server()?.ok_or(Error::NotAttached)?;
        let transport = self.server_session(&server)?;
        let page = transport.audit(u64::try_from(after.0).unwrap_or(0), limit)?;
        let services = self.service_accounts()?;
        let members = self.members()?;
        let genesis = self.roster()?.map(|r| r.genesis_user);
        let me = self.header.user_id();
        let reader = |user: Option<[u8; 16]>| -> Reader {
            let user = user.or(genesis).unwrap_or(me);
            if user == me {
                return Reader::You;
            }
            if let Some((_, name)) = services.iter().find(|(u, _)| *u == user) {
                return Reader::Service(name.clone());
            }
            members
                .iter()
                .find(|m| m.key.user_id == user)
                .map_or(Reader::Unknown, |m| Reader::Member(m.key.safety_number()))
        };
        Ok(page
            .entries
            .into_iter()
            .map(|e| AuditRecord {
                at: Timestamp(i64::try_from(e.at_ms).unwrap_or(i64::MAX)),
                device: e.device_id,
                reader: reader(e.user_id),
                ip: e.ip,
                items: e
                    .items
                    .into_iter()
                    .map(|id| (id, self.index.get(id).map(|t| t.title.clone())))
                    .collect(),
            })
            .collect())
    }
}
