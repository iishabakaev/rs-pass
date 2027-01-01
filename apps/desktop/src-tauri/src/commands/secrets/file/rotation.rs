//! Rotation authority comes from the complete native-confirmed roster, never the source.

use std::time::Duration;

use rs_pass_crypto::UserPublicKey;
use rs_pass_devsecrets::{Format, Recipients};
use rs_pass_model::VaultId;
use tauri::AppHandle;

use super::super::ring::VaultRing;
use crate::native_dialog::{Confirm, confirm_unless};
use crate::native_text::{tr, trf};
use crate::state::Session;

pub(super) fn approve(
    app: &AppHandle,
    session: &Session,
    vault: VaultId,
    generation: u64,
    users: &[UserPublicKey],
) -> bool {
    confirm_unless(
        app,
        Confirm {
            title: tr("Rotate file key?", "Сменить ключ файла?"),
            message: trf(
                "The rotated file will grant access to EXACTLY this vault and these user-key fingerprints. Compare every key with a trusted source. The source must contain exactly these recipients; no keys are suggested or authorized by its metadata.\n\nVault UUID: {}\nUser-key fingerprints (SHA-256):\n{}\n\nAll inline values will be encrypted with a fresh file key. The file identity and references stay unchanged. Old copies remain readable; rotate exposed credentials separately.",
                "Файл после смены ключа будет доступен ТОЛЬКО этому хранилищу и ключам пользователей с указанными отпечатками. Сверьте каждый ключ с доверенным источником. Список получателей исходного файла должен совпадать в точности; его метаданные не предлагают ключи и не разрешают доступ.\n\nUUID хранилища: {}\nОтпечатки ключей пользователей (SHA-256):\n{}\n\nВсе встроенные значения будут зашифрованы с новым ключом файла. Идентификатор файла и ссылки останутся без изменений. Старые копии останутся читаемыми; смените раскрытые учётные данные отдельно.",
                &[&vault.to_string(), &super::replacement::fingerprints(users)],
            ),
            allow: tr("Rotate file key", "Сменить ключ файла"),
            deny: tr("Cancel", "Отмена"),
        },
        Duration::from_secs(120),
        || session.generation() != generation,
    )
}

pub(super) fn rotate(
    bytes: &[u8],
    format: Format,
    users: &[UserPublicKey],
    ring: &VaultRing<'_>,
) -> rs_pass_devsecrets::Result<Vec<u8>> {
    super::roster::validate(bytes, format, ring.vault.id(), users)?;
    // Validate and rotate the same immutable snapshot. Output wraps use only approved keys,
    // even if a source wrap is unusable or its signing-key bytes differ from the input keys.
    rs_pass_devsecrets::rotate_for_recipients(
        bytes,
        format,
        &Recipients {
            vault: true,
            users: users.to_vec(),
        },
        ring,
    )
}
