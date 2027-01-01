use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use rs_pass_crypto::{Kek, SecretKey};
use rs_pass_diagnostics::Step;
use rs_pass_model::VaultId;
use rs_pass_vault::{PreparedRekey, RekeyStage, Rekeyed, SyncReport, Vault};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use specta::Type;

use super::{EmergencyKit, iso, stored_key};
use crate::commands::{biometric, vault};
use crate::error::{CommandError, CommandResult, ErrorCode};
use crate::p2p::Served;
use crate::state::Session;

pub(super) type Pending = Mutex<Option<(u64, PreparedRekey)>>;

#[derive(Debug, Serialize, Type)]
pub struct AccountRekeyed {
    pub kit: EmergencyKit,
    pub switched: Vec<SwitchedVault>,
    pub not_rekeyed: Vec<NotRekeyed>,
    pub reopen_error: Option<CommandError>,
}

#[derive(Debug, Serialize, Type)]
pub struct SwitchedVault {
    pub vault_id: String,
    pub name: Option<String>,
    pub rotation_error: Option<CommandError>,
    pub key_store_error: Option<CommandError>,
    pub sync_errors: Vec<CommandError>,
}

#[derive(Debug, Serialize, Type)]
pub struct NotRekeyed {
    pub vault_id: String,
    pub name: Option<String>,
    pub stage: PendingStage,
    pub error: CommandError,
}

#[derive(Debug, Serialize, Type)]
#[serde(rename_all = "snake_case")]
pub enum PendingStage {
    Skipped,
    Staged,
    Unconfirmed,
    Announced,
}

fn display_kit(kit: &rs_pass_vault::EmergencyKit) -> EmergencyKit {
    EmergencyKit {
        account_id: kit.vault_id.to_string(),
        secret_key: kit.secret_key.to_text().expose_secret().to_owned(),
        created: Some(iso(kit.created)),
    }
}

fn files(s: &Session) -> CommandResult<Vec<PathBuf>> {
    rs_pass_vault::travel::require_inactive(&s.data_dir)?;
    s.with_vault(|v| {
        Ok(rs_pass_vault::account_vaults(
            &s.data_dir,
            v,
            &s.vault_path,
        )?)
    })
}

fn endpoints(s: &Session) -> CommandResult<HashMap<VaultId, Served>> {
    let ids = s.with_account(|a| {
        let mut ids = Vec::new();
        for v in a.vaults() {
            if v.sync_p2p()?.is_some() {
                ids.push(v.id());
            }
        }
        Ok(ids)
    })?;
    ids.into_iter()
        .map(|id| Ok((id, s.p2p.served(s, id)?)))
        .collect()
}

fn sync(v: &mut Vault, nodes: &HashMap<VaultId, Served>) -> rs_pass_vault::Result<SyncReport> {
    if let Some(served) = nodes.get(&v.id()) {
        let report = v.sync_now_with_node(&served.node)?;
        served.source.serve(v)?;
        Ok(report)
    } else {
        v.sync_now()
    }
}

pub(super) fn propose(
    s: &Session,
    password: &SecretString,
    slot: &Pending,
) -> CommandResult<EmergencyKit> {
    let generation = s.generation();
    s.verify_password(password)?;
    let paths = files(s)?;
    let old = stored_key(s)?;
    let nodes = endpoints(s)?;
    let result = PreparedRekey::prepare(&paths, password, &old, |v| {
        let round = s.sync.round(v.id());
        let _guard = crate::sync::guard(&round);
        sync(v, &nodes)
    });
    // The preflight used separate file handles. Refresh the live index even on cancellation.
    s.with_account(|account| {
        if s.generation() != generation {
            return Err(ErrorCode::Locked.into());
        }
        *account = vault::open_with_key(s, account.kek())?;
        let (plan, kit) = result?;
        *crate::sync::guard(slot) = Some((generation, plan));
        Ok(display_kit(&kit))
    })
}

pub(super) fn apply(
    s: &Session,
    password: &SecretString,
    saved: &SecretString,
    original: Option<&SecretString>,
    slot: &Pending,
    restored: impl FnOnce(u64),
) -> CommandResult<AccountRekeyed> {
    let start = s.generation();
    let paths = files(s)?;
    let saved = SecretKey::parse(saved.expose_secret())?;
    let old = match original {
        Some(k) => SecretKey::parse(k.expose_secret())?,
        None => stored_key(s)?,
    };
    // Personal can be on either side of the change, even if saving its key failed.
    let current = match Vault::unlock_key(&s.vault_path, password, &old) {
        Err(rs_pass_vault::Error::Unlock) if original.is_some() => {
            Vault::unlock_key(&s.vault_path, password, &saved)?
        }
        result => result?,
    };
    let proposal = crate::sync::guard(slot).take();
    let plan = if original.is_none() {
        let (generation, plan) = proposal.ok_or(ErrorCode::InvalidInput)?;
        if generation != start {
            return Err(ErrorCode::Locked.into());
        }
        Some(plan)
    } else {
        None
    };
    let nodes = if plan.is_some() {
        HashMap::new()
    } else {
        endpoints(s)?
    };
    let stopped = start.wrapping_add(1);
    if s.generation() != start {
        return Err(ErrorCode::Locked.into());
    }
    let account = s.take_account().ok_or(ErrorCode::Locked)?;
    if s.generation() != stopped {
        return Err(ErrorCode::Locked.into());
    }
    let personal = account.personal_id();
    drop(account);
    let result = if let Some(plan) = plan {
        plan.confirm(&paths, password, &old, saved)
    } else {
        Vault::rekey_guarded(
            &paths,
            password,
            &old,
            Some(saved),
            |_| Ok(()),
            |v| sync(v, &nodes),
            |_| Ok(()),
        )
    };
    drop(nodes);
    match result {
        Err(e) => {
            if reopen(s, &current, stopped).is_ok() {
                restored(stopped.wrapping_add(1));
            }
            Err(e.into())
        }
        Ok(changed) => {
            let result = finish(s, password, &current, personal, changed, stopped);
            if result.reopen_error.is_none() {
                restored(stopped.wrapping_add(1));
            }
            Ok(result)
        }
    }
}

pub(super) fn reopen(s: &Session, current: &Kek, stopped: u64) -> CommandResult<()> {
    let account = vault::open_with_key(s, current)?;
    s.initialize_account(|| {
        if s.generation() != stopped {
            return Err(ErrorCode::Locked.into());
        }
        Ok((account, ()))
    })
}

fn finish(
    s: &Session,
    password: &SecretString,
    current: &Kek,
    personal: VaultId,
    changed: Rekeyed,
    stopped: u64,
) -> AccountRekeyed {
    let key = &changed.kit.secret_key;
    let mut switched = Vec::new();
    for file in &changed.switched {
        switched.push(SwitchedVault {
            vault_id: file.vault_id.to_string(),
            name: file.name.clone(),
            rotation_error: file
                .rotation_error
                .as_ref()
                .map(|e| CommandError::caused(ErrorCode::SyncFailed, e).at(Step::Account)),
            key_store_error: s
                .key_store
                .save(file.vault_id, key)
                .err()
                .map(account_error),
            sync_errors: Vec::new(),
        });
    }
    if !switched.is_empty() {
        biometric::disable(s, personal);
    }
    // A changed sibling might no longer open with Personal's current key.
    for (file, (_, opened)) in switched.iter_mut().zip(changed.reopen(password)) {
        let result = opened.and_then(|mut v| {
            if v.syncs()? {
                collect_sync(file, v.sync_now()?);
            }
            Ok(())
        });
        if let Err(e) = result {
            file.sync_errors.push(account_error(e));
        }
    }
    let reopened = if changed.rekeyed.contains(&s.vault_path) {
        Vault::unlock_key(&s.vault_path, password, key)
            .map_err(account_error)
            .and_then(|kek| reopen(s, &kek, stopped))
    } else {
        reopen(s, current, stopped)
    };
    if reopened.is_ok() {
        biometric::password_unlocked(s, personal);
    }
    let reopen_error = reopened.err().map(|e| e.at(Step::Account));
    AccountRekeyed {
        kit: display_kit(&changed.kit),
        switched,
        not_rekeyed: changed
            .not_rekeyed
            .into_iter()
            .map(|n| NotRekeyed {
                vault_id: n.vault_id.to_string(),
                name: n.name,
                stage: match n.stage {
                    RekeyStage::Skipped => PendingStage::Skipped,
                    RekeyStage::Staged => PendingStage::Staged,
                    RekeyStage::Unconfirmed => PendingStage::Unconfirmed,
                    RekeyStage::Announced => PendingStage::Announced,
                },
                error: account_error(n.error),
            })
            .collect(),
        reopen_error,
    }
}

fn account_error(e: rs_pass_vault::Error) -> CommandError {
    CommandError::from(e).at(Step::Account)
}

fn collect_sync(file: &mut SwitchedVault, report: SyncReport) {
    file.sync_errors.extend(
        report
            .transport_errors
            .into_iter()
            .map(|(_, e)| account_error(e)),
    );
    file.sync_errors
        .extend(report.errors.into_iter().map(|(_, e)| account_error(e)));
    if report.unreachable_peers > 0 {
        file.sync_errors
            .push(CommandError::from(ErrorCode::PeerUnreachable).at(Step::Account));
    }
}

#[cfg(test)]
pub(crate) fn rekey(s: &Session, password: &SecretString) -> CommandResult<AccountRekeyed> {
    let slot = Pending::default();
    let kit = propose(s, password, &slot)?;
    apply(
        s,
        password,
        &SecretString::from(kit.secret_key),
        None,
        &slot,
        |_| {},
    )
}
