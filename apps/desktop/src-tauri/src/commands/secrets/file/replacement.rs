//! Complete, explicitly approved recipient roster; source metadata never grants access.

use std::fmt::Write as _;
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
    let fingerprints = fingerprints(users);
    confirm_unless(
        app,
        Confirm {
            title: tr("Replace file recipients?", "Заменить получателей файла?"),
            message: trf(
                "The new file will grant access to EXACTLY this vault and these user-key fingerprints. Compare every key with a trusted source. No existing recipient will be retained automatically.\n\nVault UUID: {}\nUser-key fingerprints (SHA-256):\n{}\n\nAll inline values will be encrypted with a fresh file key and identity. References stay unchanged. Old copies remain readable; rotate exposed credentials separately.",
                "Новый файл будет доступен ТОЛЬКО этому хранилищу и ключам пользователей с указанными отпечатками. Сверьте каждый ключ с доверенным источником. Прежние получатели не сохраняются автоматически.\n\nUUID хранилища: {}\nОтпечатки ключей пользователей (SHA-256):\n{}\n\nВсе встроенные значения будут зашифрованы с новым ключом и идентификатором файла. Ссылки останутся без изменений. Старые копии останутся читаемыми; смените раскрытые учётные данные отдельно.",
                &[&vault.to_string(), &fingerprints],
            ),
            allow: tr("Replace recipients", "Заменить получателей"),
            deny: tr("Cancel", "Отмена"),
        },
        Duration::from_secs(120),
        || session.generation() != generation,
    )
}

pub(super) fn fingerprints(users: &[UserPublicKey]) -> String {
    let mut fingerprints = users.iter().map(fingerprint).collect::<Vec<_>>().join("\n");
    if fingerprints.is_empty() {
        fingerprints.push_str(tr(
            "None — selected vault only",
            "Нет — только выбранное хранилище",
        ));
    }
    fingerprints
}

pub(super) fn fingerprint(user: &UserPublicKey) -> String {
    user.fingerprint()
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

pub(super) fn encrypt(
    bytes: &[u8],
    format: Format,
    users: &[UserPublicKey],
    ring: &VaultRing<'_>,
) -> rs_pass_devsecrets::Result<Vec<u8>> {
    // Decrypt verifies the content before encryption. Never consult the old recipient
    // roster to decide who receives the fresh data key; references are not resolved.
    let plain = rs_pass_devsecrets::decrypt(bytes, format, ring, false)?;
    if u64::try_from(plain.len()).unwrap_or(u64::MAX) > super::MAX_BYTES {
        return Err(rs_pass_devsecrets::Error::Parse {
            format,
            reason: "decrypted file exceeds desktop size limit".to_owned(),
        });
    }
    rs_pass_devsecrets::encrypt(
        &plain,
        format,
        &Recipients {
            vault: true,
            users: users.to_vec(),
        },
        ring,
    )
}
