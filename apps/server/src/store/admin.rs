//! Metadata for the server owner's administration view.

use rs_pass_model::{DeviceId, VaultId};
use serde::{Serialize, Serializer};

#[derive(Debug, Serialize)]
pub(crate) struct AdminTotals {
    pub(crate) vaults: u64,
    pub(crate) stored_bytes: u64,
    pub(crate) devices: u64,
    pub(crate) active_sessions: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminVault {
    #[serde(serialize_with = "serialize_vault_id")]
    pub(crate) id: VaultId,
    pub(crate) stored_bytes: u64,
    pub(crate) devices: u64,
    pub(crate) active_sessions: u64,
    pub(crate) last_sync_ms: Option<u64>,
    pub(crate) quota_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminDevice {
    #[serde(serialize_with = "serialize_device_id")]
    pub(crate) id: DeviceId,
    pub(crate) blocked: bool,
    #[serde(skip)]
    pub(crate) cert: Vec<u8>,
}

#[derive(Debug)]
pub(crate) struct StoredAdminOverview {
    pub(crate) totals: AdminTotals,
    pub(crate) vaults: Vec<AdminVault>,
}

fn serialize_vault_id<S: Serializer>(id: &VaultId, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(id)
}

fn serialize_device_id<S: Serializer>(id: &DeviceId, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(id)
}

#[cfg(test)]
mod device_block_tests;

#[cfg(test)]
mod tests;
