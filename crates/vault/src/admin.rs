//! Prepare a signed admin-panel approval without publishing from the owner device.

use rs_pass_model::{DeviceId, VaultId};
use rs_pass_sync_client::{ServerTransport, Transport as _};
use rs_pass_sync_proto::DeviceCert;
use rs_pass_sync_proto::admin::{AdminAction, AdminChange};
use rs_pass_sync_proto::membership::{Role, UserId};
use zeroize::Zeroizing;

use crate::{Error, Result, ServiceAccount, Vault};

/// Owner intent for a disposable copy of a local vault.
#[derive(Debug)]
pub enum AdminOperation<'a> {
    CreateService {
        name: &'a str,
        role: Role,
    },
    AddService {
        account: Box<ServiceAccount>,
        role: Role,
    },
    SetServiceRole {
        device: DeviceId,
        member: VaultId,
        role: Role,
    },
    RemoveService {
        device: DeviceId,
        member: VaultId,
    },
    RevokeDevice(DeviceId),
}

/// Transfer the approval to the operator and any new token to the workload.
pub struct PreparedAdminChange {
    pub device: DeviceId,
    pub approval: Vec<u8>,
    pub token: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for PreparedAdminChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreparedAdminChange")
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// Stage an approval in a disposable local snapshot. This mutates that snapshot
    /// and reads the server's current join file. It sends no writes to the relay.
    ///
    /// # Errors
    /// An unavailable or untrusted join, missing owner role, invalid operation, or
    /// storage error.
    pub fn prepare_admin_change(
        &mut self,
        operation: AdminOperation<'_>,
    ) -> Result<PreparedAdminChange> {
        crate::members::operation_log::run("prepare_admin_change", || {
            self.stage_admin_approval(operation)
        })
    }

    fn stage_admin_approval(
        &mut self,
        operation: AdminOperation<'_>,
    ) -> Result<PreparedAdminChange> {
        let server = self.sync_server()?.ok_or(Error::NotAttached)?;
        let base = ServerTransport::open(&server, self.id())?
            .read_join()?
            .ok_or(Error::NotAttached)?;
        // A file that misses locally staged changes is not an eligible base.
        if self.absorb_join(&base)?.is_some() {
            return Err(Error::KeyEpochConflict);
        }
        if self.my_role()? != Some(Role::Owner) {
            return Err(Error::NotOwner);
        }
        let (action, device, certificate, token) = self.stage_admin_change(operation, &server)?;
        let mut revocations: Vec<_> = self.revocations()?.into_values().map(|(r, _)| r).collect();
        revocations.sort_by_key(|r| *r.device_id.as_bytes());
        let mut join = self
            .build_join(&base, revocations)?
            .ok_or(Error::NotOwner)?;
        if matches!(action, AdminAction::SetServiceRole(_)) {
            join.wrapped_vault_key.clone_from(&base.wrapped_vault_key);
            join.wrapped_index_key.clone_from(&base.wrapped_index_key);
            join.retired.clone_from(&base.retired);
            join.sign(self.keys.user.signing_key())?;
        }
        join.checkpoint_acks.clone_from(&base.checkpoint_acks);
        let approval = AdminChange {
            vault: self.id(),
            device,
            action,
            owner: self.header.user_id(),
            base: AdminChange::base_digest(&base)?,
            join: join.to_cbor()?,
            certificate,
        }
        .sign(self.keys.user.signing_key())?;
        Ok(PreparedAdminChange {
            device,
            approval,
            token,
        })
    }

    fn stage_admin_change(
        &mut self,
        operation: AdminOperation<'_>,
        server: &str,
    ) -> Result<Staged> {
        let (device, action) = match operation {
            AdminOperation::CreateService { name, role } => {
                let token = self.create_service_account(name, role)?;
                let account = ServiceAccount::parse(&token)?;
                return service_grant(&account, role, token);
            }
            AdminOperation::AddService { account, role } => {
                if account.server() != server {
                    return Err(Error::FolderMismatch);
                }
                let certificate = account.certificate().to_vec();
                let device = DeviceCert::from_cbor(&certificate)?.device_id;
                let name = account
                    .name()
                    .unwrap_or_else(|| "service account".to_owned());
                let token = self.add_service_account(*account, &name, role)?;
                return Ok((
                    AdminAction::GrantService(role),
                    device,
                    Some(certificate),
                    Some(token),
                ));
            }
            AdminOperation::SetServiceRole {
                device,
                member,
                role,
            } => {
                self.set_member_role(service_member(self, member)?, role)?;
                (device, AdminAction::SetServiceRole(role))
            }
            AdminOperation::RemoveService { device, member } => {
                self.remove_member(service_member(self, member)?)?;
                (device, AdminAction::RemoveService)
            }
            AdminOperation::RevokeDevice(device) => {
                self.stage_device_revocation(device)?;
                (device, AdminAction::RevokeDevice)
            }
        };
        Ok((action, device, None, None))
    }

    fn stage_device_revocation(&mut self, device: DeviceId) -> Result<()> {
        if device == self.author.device || self.revocations()?.contains_key(&device) {
            return Err(Error::CannotRevoke(device));
        }
        // The signed join travels through an operator. Anchor it to this vault id
        // even when the old join predates membership.
        self.start_membership()?;
        self.stage_revocation(device)?;
        self.rotate_for_members()
    }
}

type Staged = (
    AdminAction,
    DeviceId,
    Option<Vec<u8>>,
    Option<Zeroizing<String>>,
);

fn service_grant(account: &ServiceAccount, role: Role, token: Zeroizing<String>) -> Result<Staged> {
    let certificate = account.certificate().to_vec();
    let device = DeviceCert::from_cbor(&certificate)?.device_id;
    Ok((
        AdminAction::GrantService(role),
        device,
        Some(certificate),
        Some(token),
    ))
}

fn service_member(vault: &Vault, member: VaultId) -> Result<UserId> {
    let id = *member.as_bytes();
    if id == vault.header.user_id() {
        return Err(Error::NotMember);
    }
    vault
        .roster()?
        .filter(|roster| roster.active(&id).is_some())
        .ok_or(Error::NotMember)?;
    Ok(id)
}
