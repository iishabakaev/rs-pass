use rs_pass_diagnostics::Cause;
use rs_pass_model::{ItemId, VaultId};

use super::super::{count, now, to_dto_warnings, transfer_error};
use super::CredentialExchangeResult;
use crate::error::{CommandError, CommandResult, ErrorCode};
use crate::state::Session;

#[cfg(target_os = "ios")]
use {
    super::super::{ImportFile, ImportFormat, blocking, import_generation, set_picked},
    super::CredentialExchangeReceived,
    crate::error::internal,
    crate::item_view::{parse_id, parse_vault_id},
    crate::state::PendingImport,
    rs_pass_diagnostics::Step,
    rs_pass_tauri_plugin::{Error as NativeError, MobileExt as _},
    secrecy::SecretString,
    tauri::{AppHandle, Manager as _, ipc::Channel},
    tauri_specta::Event as _,
};

#[cfg(target_os = "ios")]
pub(crate) fn listen(app: &AppHandle) {
    let handle = app.clone();
    let plugin = app.rs_pass();
    tauri::async_runtime::spawn(async move {
        let channel = Channel::new(move |_| {
            let _ = CredentialExchangeReceived.emit(&handle);
            Ok(())
        });
        if plugin.credential_exchange_listen(channel).await.is_err() {
            let _ = failed("LISTEN").at(Step::Import);
        }
    });
}

#[cfg(target_os = "ios")]
pub(super) async fn status(app: AppHandle) -> CommandResult<Option<bool>> {
    app.rs_pass()
        .credential_exchange_status()
        .await
        .map_err(|_| failed("STATUS"))
}

#[cfg(target_os = "ios")]
pub(super) async fn receive(app: AppHandle) -> CommandResult<Option<ImportFile>> {
    let generation = import_generation(app.clone()).await?;
    let Some(bytes) = app
        .rs_pass()
        .credential_exchange_receive()
        .await
        .map_err(|_| failed("RECEIVE"))?
    else {
        return Ok(None);
    };
    blocking(app, move |s| {
        set_picked(s, generation, |pending| {
            *pending = PendingImport {
                file: Some(bytes),
                keyfile: None,
            };
        })?;
        Ok(Some(ImportFile {
            file_name: String::new(),
            format: Some(ImportFormat::Cxf),
        }))
    })
    .await
}

#[cfg(target_os = "ios")]
pub(super) async fn send(
    app: AppHandle,
    master: SecretString,
    vault: String,
    item: Option<String>,
) -> CommandResult<Option<CredentialExchangeResult>> {
    let vault = parse_vault_id(&vault)?;
    let item = item.as_deref().map(parse_id).transpose()?;
    let generation = import_generation(app.clone()).await?;
    blocking(app.clone(), move |s| {
        s.verify_password(&master)?;
        s.with_account(|_| s.ensure_generation(generation))
    })
    .await?;
    let _picker = reserve_export(&app.state::<Session>(), generation)?;
    let plugin = app.rs_pass();
    match plugin.credential_exchange_prepare().await {
        Ok(()) => {}
        Err(NativeError::Cancelled) => return Ok(None),
        Err(_) => return Err(failed("PREPARE")),
    }
    let result = blocking(app.clone(), move |s| export(s, generation, vault, item))
        .await
        .and_then(|exported| {
            app.state::<Session>().ensure_generation(generation)?;
            Ok(exported)
        });
    match result {
        Ok((exported, result)) if result.passkeys > 0 => {
            let cxf = std::str::from_utf8(&exported).map_err(|e| internal(&e))?;
            plugin
                .credential_exchange_send(cxf)
                .await
                .map_err(|_| failed("SEND"))?;
            Ok(Some(result))
        }
        result => {
            plugin.credential_exchange_cancel().await;
            result.map(|(_, summary)| Some(summary))
        }
    }
}

fn failed(stage: &'static str) -> CommandError {
    CommandError::with_cause(ErrorCode::Internal, Cause::named("CXP", stage))
}

// The plugin owns a single picker. Keep its reservation until send or cancel returns,
// so an old Rust reply cannot cancel the next profile's export after a reset.
fn reserve_export(
    s: &Session,
    generation: u64,
) -> CommandResult<tokio::sync::MutexGuard<'static, ()>> {
    static EXPORT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let picker = EXPORT.try_lock().map_err(|_| failed("PREPARE"))?;
    s.ensure_generation(generation)?;
    Ok(picker)
}

fn export(
    s: &Session,
    generation: u64,
    vault: VaultId,
    item: Option<ItemId>,
) -> CommandResult<(zeroize::Zeroizing<Vec<u8>>, CredentialExchangeResult)> {
    s.with_vault_id(vault, |vault| {
        s.ensure_generation(generation)?;
        let items = vault.active_passkey_items(item)?;
        let (exported, passkeys) =
            rs_pass_import_export::export_passkeys(&items, now()).map_err(transfer_error)?;
        Ok((
            exported.bytes,
            CredentialExchangeResult {
                passkeys: count(passkeys),
                warnings: to_dto_warnings(exported.warnings),
            },
        ))
    })
}

#[cfg(test)]
mod tests {
    use rs_pass_import_export::{Format, ImportOptions};
    use rs_pass_model::{ItemKind, UrlRule};
    use rs_pass_vault::{Vault, new_login};
    use secrecy::SecretString;

    use super::*;
    use crate::commands::tests::{PASSWORD, session};
    use crate::state::Account;

    #[test]
    fn a_picker_still_cancelling_cannot_be_reused_by_the_new_profile() -> CommandResult<()> {
        use crate::commands::vault;
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let pw = SecretString::from(PASSWORD);
        vault::create(&s, &pw)?;
        let old = s.generation();
        let picker = reserve_export(&s, old)?;
        s.lock();
        vault::reset(&s)?;
        vault::create(&s, &pw)?;
        assert!(reserve_export(&s, s.generation()).is_err());
        drop(picker);
        assert_eq!(reserve_export(&s, old).unwrap_err().code, ErrorCode::Locked);
        drop(reserve_export(&s, s.generation())?);
        Ok(())
    }

    fn add(writer: &mut Vault, marker: u8) -> CommandResult<ItemId> {
        let url = "https://example.test";
        let mut item = new_login(url, "ann", "test", None, UrlRule::Domain).expect("login");
        let (mut key, _) = rs_pass_passkey::create(
            &rs_pass_passkey::origin_of(url).expect("origin"),
            r#"{"rp":{"id":"example.test","name":"Example"},"user":{"id":"AQ","name":"ann","displayName":"Ann"},"challenge":"AA","pubKeyCredParams":[{"type":"public-key","alg":-7}]}"#,
            &[], true, now(),
        ).expect("fixture");
        key.credential_id = vec![marker; 16];
        if let ItemKind::Login(login) = &mut item.kind {
            login.passkeys.push(key);
        }
        let id = item.id;
        writer.put(item)?;
        Ok(id)
    }

    #[test]
    fn exchange_selects_the_requested_copy_after_recreate() -> CommandResult<()> {
        use crate::commands::{vault, vaults};

        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let password = SecretString::from(PASSWORD);
        vault::create(&s, &password)?;
        let old = vaults::add(&s, "Work")?.id.parse().expect("old");
        let id = s.with_vault_id(old, |v| add(v, 1))?;
        let recreated = vaults::recreate::recreate(&s, old, &password)?;
        let new = recreated.vault.id.parse().expect("new");
        let count = |vault| export(&s, s.generation(), vault, Some(id)).map(|(_, r)| r.passkeys);
        assert_eq!((count(old)?, count(new)?), (1, 1));
        s.with_vault_id(new, |v| Ok(v.trash(id)?))?;
        assert_eq!((count(old)?, count(new)?), (1, 0));
        Ok(())
    }

    #[test]
    fn exchange_rechecks_active_keys_after_the_picker_and_rejects_a_new_session()
    -> CommandResult<()> {
        let dir = tempfile::tempdir().expect("tempdir");
        let s = session(&dir);
        let (mut writer, _) =
            Vault::create_for_tests(&s.vault_path, &SecretString::from(PASSWORD))?;
        let old = add(&mut writer, 1)?;
        s.open(Account::new(Vault::unlock_with_key(
            &s.vault_path,
            writer.kek(),
        )?));
        let generation = s.generation();
        let vault_id = writer.id();
        let read = |selected| -> CommandResult<Vec<u8>> {
            let (bytes, result) = export(&s, generation, vault_id, selected)?;
            if result.passkeys == 0 {
                return Ok(Vec::new());
            }
            let options = ImportOptions {
                vault_id,
                now: now(),
                password: None,
                keyfile: None,
            };
            let imported = rs_pass_import_export::import(Format::Cxf, &bytes, &options)
                .expect("read exchanged credentials");
            let mut ids = Vec::new();
            for item in imported.items {
                if let ItemKind::Login(login) = item.kind {
                    ids.extend(login.passkeys.iter().map(|key| key.credential_id[0]));
                }
            }
            ids.sort_unstable();
            assert_eq!(ids.len(), result.passkeys as usize);
            Ok(ids)
        };
        writer.trash(old)?;
        let fresh = add(&mut writer, 2)?;
        assert_eq!(read(None)?, [2]);
        assert_eq!(read(Some(old))?, [] as [u8; 0]);
        assert_eq!(read(Some(fresh))?, [2]);
        writer.restore(old)?;
        assert_eq!(read(None)?, [1, 2]);
        s.lock();
        assert_eq!(read(None).unwrap_err().code, ErrorCode::Locked);
        s.open(Account::new(Vault::unlock_with_key(
            &s.vault_path,
            writer.kek(),
        )?));
        assert_eq!(read(None).unwrap_err().code, ErrorCode::Locked);
        Ok(())
    }
}
