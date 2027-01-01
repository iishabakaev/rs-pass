//! `KeeAgent` stores its key selection as UTF-16LE XML in the `KeeAgent.settings` attachment.
//! Older databases use a string field. A filename outside the database is never resolved.
mod ppk;

use keepass::db::EntryRef;
use rs_pass_model::{Item, SecretText, SshKey};
use serde::Deserialize;
use ssh_key::{Algorithm, HashAlg, Kdf, PrivateKey};
use zeroize::Zeroizing;

type Reason = &'static str;
const SETTINGS: &str = "KeeAgent.settings";
const LEGACY_SETTINGS: &str = "KeeAgent.Settings";
const SETTINGS_LIMIT: usize = 64 * 1024;
const BAD_SETTINGS: Reason = "unreadable KeeAgent settings";

#[expect(
    clippy::struct_excessive_bools,
    reason = "KeeAgent XML flags are independent"
)]
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Settings {
    add_at_database_open: Option<bool>,
    allow_use_of_ssh_key: bool,
    use_confirm_constraint_when_adding: bool,
    use_lifetime_constraint_when_adding: bool,
    use_destination_constraint_when_adding: bool,
    location: Location,
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Location {
    selected_type: String,
    attachment_name: String,
}

pub(super) fn key(entry: &EntryRef<'_>, item: &Item) -> Result<Option<SshKey>, Reason> {
    let settings = if let Some(legacy) = entry.get(LEGACY_SETTINGS).filter(|s| !s.is_empty()) {
        parse(legacy)?
    } else if let Some(binary) = entry.attachment_by_name(SETTINGS) {
        let bytes = binary.data.get();
        if bytes.len() > SETTINGS_LIMIT || !bytes.len().is_multiple_of(2) {
            return Err(BAD_SETTINGS);
        }
        let words = Zeroizing::new(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_le_bytes)
                .collect::<Vec<_>>(),
        );
        let text = Zeroizing::new(String::from_utf16(&words).map_err(|_| BAD_SETTINGS)?);
        parse(text.trim_start_matches('\u{feff}'))?
    } else {
        return Ok(None);
    };
    if !settings.allow_use_of_ssh_key {
        return Ok(None);
    }
    if settings.location.selected_type != "attachment" {
        return Err("KeeAgent refers to an external key file");
    }
    let name = &settings.location.attachment_name;
    if settings.add_at_database_open == Some(false)
        || settings.use_lifetime_constraint_when_adding
        || settings.use_destination_constraint_when_adding
        || settings.use_confirm_constraint_when_adding
        || entry
            .attachment_by_name(&format!("{name}-cert.pub"))
            .is_some()
    {
        return Err("KeeAgent constraints or certificates require manual review");
    }
    let data = item
        .attachments
        .get(name)
        .ok_or("KeeAgent key attachment unavailable")?;
    let password = entry.get_password().filter(|s| !s.is_empty());
    let bytes = data.expose();
    let key = if bytes.starts_with(b"PuTTY-User-Key-File-") {
        ppk::import(bytes, password)?
    } else {
        from_openssh(bytes, password)?
    };
    if let Some(sidecar) = entry.attachment_by_name(&format!("{name}.pub")) {
        let public = std::str::from_utf8(sidecar.data.get())
            .ok()
            .and_then(|text| ssh_key::PublicKey::from_openssh(text).ok())
            .ok_or("unreadable KeeAgent public key")?;
        if public.fingerprint(HashAlg::Sha256).to_string() != key.fingerprint {
            return Err("KeeAgent public key differs from the attached private key");
        }
    }
    Ok(Some(key))
}

#[derive(Deserialize)]
enum Root {
    EntrySettings(Settings),
}

fn parse(text: &str) -> Result<Settings, Reason> {
    if text.len() > SETTINGS_LIMIT {
        return Err(BAD_SETTINGS);
    }
    let Root::EntrySettings(settings) = quick_xml::de::from_str(text).map_err(|_| BAD_SETTINGS)?;
    Ok(settings)
}

fn from_openssh(bytes: &[u8], password: Option<&str>) -> Result<SshKey, Reason> {
    let pem = std::str::from_utf8(bytes).map_err(|_| "unsupported SSH key file")?;
    let parsed = PrivateKey::from_openssh(pem).map_err(|_| "unsupported SSH key file")?;
    if !matches!(
        parsed.algorithm(),
        Algorithm::Ed25519 | Algorithm::Ecdsa { .. }
    ) {
        return Err("unsupported SSH key algorithm");
    }
    let decrypted;
    let (private, passphrase) = if parsed.is_encrypted() {
        if !matches!(parsed.kdf(), Kdf::Bcrypt { rounds, .. } if *rounds <= 1024) {
            return Err("SSH key derivation exceeds the import limit");
        }
        let pass = password.ok_or("encrypted key needs the KeePass entry password")?;
        decrypted = parsed
            .decrypt(pass)
            .map_err(|_| "SSH key could not be decrypted")?;
        (&decrypted, Some(pass))
    } else {
        (&parsed, None)
    };
    // ssh-key drops the suffix after the first invalid byte in OpenSSH public text.
    private
        .comment()
        .as_str()
        .map_err(|_| "SSH key comment is not UTF-8")?;
    ssh_item(&parsed, pem, passphrase)
}

fn ssh_item(parsed: &PrivateKey, pem: &str, passphrase: Option<&str>) -> Result<SshKey, Reason> {
    Ok(SshKey {
        private_key: SecretText::from(pem.to_owned()),
        public_key: parsed
            .public_key()
            .to_openssh()
            .map_err(|_| "unreadable SSH public key")?,
        fingerprint: parsed.public_key().fingerprint(HashAlg::Sha256).to_string(),
        algorithm: parsed.algorithm().to_string(),
        passphrase: passphrase.map(|pass| SecretText::from(pass.to_owned())),
        hosts: Vec::new(),
    })
}
