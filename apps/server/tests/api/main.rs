//! HTTP API against an in-process server (`docs/tech/sync.md` § Server transport).

mod admin;
mod admin_device_limit;
mod admin_devices;
mod admin_owner_changes;
mod admin_quotas;
mod admin_registration;
mod admin_sessions;
mod admin_storage_default;
mod admin_vault_limit;
mod admin_vaults;
mod audit;
mod diagnostics;
mod join;
mod limits;
mod log;
mod login;
mod shared;
mod snapshot_shares;
mod support;
mod sync_activity;
mod tls;
mod usage;
