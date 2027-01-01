//! `KeePass` KDBX import (`keepass` crate). KDBX 4 primary; KDBX 3 and KDB open if the crate can.

use keepass::db::{Entry, EntryRef, GroupRef};
use keepass::error::{DatabaseKeyError, DatabaseOpenError};
use keepass::{Database, DatabaseKey};
use rs_pass_model::{
    CustomKind, Item, ItemKind, Login, PasswordHistoryEntry, SecretText, Timestamp, UrlMatch,
    UrlRule,
};
use secrecy::ExposeSecret;
use std::panic::AssertUnwindSafe;

mod header;
mod keeagent;

use crate::draft::{Warnings, fallback_title, new_item, push_custom, secret_opt, text_opt};
use crate::{Error, Format, ImportOptions, Imported, Result, WarningKind};

const TITLE: &str = "Title";
const USERNAME: &str = "UserName";
const PASSWORD: &str = "Password";
const URL: &str = "URL";
const NOTES: &str = "Notes";
const OTP: &str = "otp";
const TOTP_SEED: &str = "TOTP Seed";
const TOTP_SETTINGS: &str = "TOTP Settings";
const MAPPED: [&str; 8] = [
    TITLE,
    USERNAME,
    PASSWORD,
    URL,
    NOTES,
    OTP,
    TOTP_SEED,
    TOTP_SETTINGS,
];

pub(crate) fn import(bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    header::check_kdf_cost(bytes)?;
    let key = key(options)?;
    // The crate panics on some malformed fields past the header (inner header after
    // decryption); a crafted file with a known password must not take the process down.
    let db = std::panic::catch_unwind(AssertUnwindSafe(|| Database::parse(bytes, key)))
        .map_err(|_| Error::Parse {
            format: Format::KeePass,
            reason: "corrupt database".to_owned(),
        })?
        .map_err(|e| open_error(&e))?;
    let mut ctx = Walk {
        options,
        db: &db,
        warnings: Warnings::default(),
        items: Vec::new(),
        position: 0,
    };
    ctx.group(&db.root(), &mut Vec::new(), false);
    Ok(Imported {
        items: ctx.items,
        warnings: ctx.warnings.0,
    })
}

fn key(options: &ImportOptions<'_>) -> Result<DatabaseKey> {
    if options.password.is_none() && options.keyfile.is_none() {
        return Err(Error::PasswordRequired(Format::KeePass));
    }
    let mut key = DatabaseKey::new();
    if let Some(password) = options.password {
        key = key.with_password(password.expose_secret());
    }
    if let Some(mut keyfile) = options.keyfile {
        key = key
            .with_keyfile(&mut keyfile)
            .map_err(|_| Error::WrongPassword)?;
    }
    Ok(key)
}

fn open_error(e: &DatabaseOpenError) -> Error {
    let reason = match e {
        DatabaseOpenError::Key(DatabaseKeyError::Io(_) | DatabaseKeyError::Xml(_)) => {
            "unreadable key file"
        }
        DatabaseOpenError::Key(_) => return Error::WrongPassword,
        DatabaseOpenError::UnsupportedVersion => {
            return Error::Unsupported {
                format: Format::KeePass,
                reason: "database version",
            };
        }
        DatabaseOpenError::Io(_) | DatabaseOpenError::UnexpectedEof => "truncated file",
        DatabaseOpenError::VersionParse(_) => "not a KeePass database",
        DatabaseOpenError::Cryptography(_) => "decryption failed",
        _ => "corrupt database",
    };
    Error::Parse {
        format: Format::KeePass,
        reason: reason.to_owned(),
    }
}

struct Walk<'a, 'o> {
    options: &'a ImportOptions<'o>,
    db: &'a Database,
    warnings: Warnings,
    items: Vec<Item>,
    position: usize,
}

impl Walk<'_, '_> {
    /// Depth-first; `path` holds group names below the root (one tag each).
    fn group(&mut self, group: &GroupRef<'_>, path: &mut Vec<String>, trashed: bool) {
        let trashed = trashed
            || self
                .db
                .recycle_bin()
                .is_some_and(|bin| bin.id() == group.id());
        for entry in group.entries() {
            let item = self.entry(&entry, path, trashed);
            let key = match keeagent::key(&entry, &item) {
                Ok(Some(key)) => {
                    let mut companion = new_item(
                        self.options,
                        format!("{} (SSH key)", item.title),
                        ItemKind::SshKey(key),
                    );
                    companion.tags.clone_from(&item.tags);
                    companion.created = item.created;
                    companion.modified = item.modified;
                    companion.deleted_at = item.deleted_at;
                    Some(companion)
                }
                Ok(None) => None,
                Err(reason) => {
                    self.warnings
                        .push(&item.title, WarningKind::SshKeyNotImported { reason });
                    None
                }
            };
            self.items.push(item);
            self.items.extend(key);
            self.position += 1;
        }
        for child in group.groups() {
            let is_bin = self
                .db
                .recycle_bin()
                .is_some_and(|bin| bin.id() == child.id());
            if !is_bin {
                path.push(child.name.clone());
            }
            self.group(&child, path, trashed);
            if !is_bin {
                path.pop();
            }
        }
    }

    fn entry(&mut self, entry: &EntryRef<'_>, path: &[String], trashed: bool) -> Item {
        let title = fallback_title(entry.get_title(), entry.get_url(), self.position);
        let login = Login {
            urls: entry
                .get_url()
                .and_then(|u| text_opt(Some(u)))
                .map(|url| UrlMatch {
                    url,
                    rule: UrlRule::Domain,
                })
                .into_iter()
                .collect(),
            username: text_opt(entry.get_username()),
            password: secret_opt(entry.get_password()),
            totp: None,
            password_history: password_history(entry, self.options.now),
            passkeys: Vec::new(),
            ..Login::default()
        };
        let mut item = new_item(self.options, title, ItemKind::Login(login));
        item.notes = secret_opt(entry.get(NOTES));
        item.tags = path
            .iter()
            .cloned()
            .chain(entry.tags.iter().cloned())
            .collect();
        if let Some(created) = entry.times.creation {
            item.created = from_database_time(created);
        }
        item.modified = entry
            .times
            .last_modification
            .map_or(item.created, from_database_time);
        if trashed {
            item.deleted_at = Some(self.options.now);
            self.warnings
                .push(&item.title, WarningKind::RecycleBinToTrash);
        }
        self.totp(entry, &mut item);
        custom_fields(entry, &mut item);
        // Stable selection if the source entry exceeds the per-item limits.
        let mut files: Vec<_> = entry.attachments_named().collect();
        files.sort_unstable_by_key(|(name, _)| *name);
        for (name, file) in files {
            if item.attachments.add_bytes(name, file.data.get()).is_err() {
                self.warnings
                    .push(&item.title, WarningKind::AttachmentNotImported);
            }
        }
        item
    }

    fn totp(&mut self, entry: &Entry, item: &mut Item) {
        let account = entry.get_username();
        let (raw, uri) = if let Some(otp) = entry.get(OTP).filter(|v| !v.is_empty()) {
            (otp, crate::totp::to_uri(otp, None, account))
        } else if let Some(seed) = entry.get(TOTP_SEED).filter(|v| !v.is_empty()) {
            (
                seed,
                self.seed_uri(seed, entry.get(TOTP_SETTINGS), account, &item.title),
            )
        } else {
            return;
        };
        if let (Some(uri), ItemKind::Login(login)) = (uri, &mut item.kind) {
            login.totp = Some(uri);
        } else {
            self.warnings
                .push(&item.title, WarningKind::UnrecognizedTotpKeptHidden);
            push_custom(item, "TOTP", CustomKind::Hidden, Some(raw));
        }
    }

    /// `KeePass` 2 `TOTP Seed` + `TOTP Settings` (`period;digits`, digits may be `S` for Steam).
    fn seed_uri(
        &mut self,
        seed: &str,
        settings: Option<&str>,
        account: Option<&str>,
        title: &str,
    ) -> Option<SecretText> {
        let base = crate::totp::to_uri(seed, None, account)?;
        let Some((period, digits)) = settings.and_then(|s| s.split_once(';')) else {
            return Some(base);
        };
        let (period, digits) = (period.trim(), digits.trim());
        if digits.eq_ignore_ascii_case("S") {
            return crate::totp::to_uri(&format!("steam://{seed}"), None, account);
        }
        let valid = period.parse::<u32>().is_ok() && digits.parse::<u8>().is_ok();
        if !valid {
            self.warnings.push(title, WarningKind::TotpSettingsIgnored);
            return Some(base);
        }
        let uri = format!("{}&period={period}&digits={digits}", base.expose());
        rs_pass_otp::parse_uri(SecretText::from(uri))
            .ok()
            .map(|t| t.uri)
    }
}

fn from_database_time(time: jiff::civil::DateTime) -> Timestamp {
    let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
    // KeePass stores UTC at second precision. Jiff's civil range fits in i64 milliseconds.
    Timestamp(time.duration_since(epoch).as_secs() * 1_000)
}

/// Passwords of older versions that differ from the current one, newest first, deduplicated.
fn password_history(entry: &Entry, now: Timestamp) -> Vec<PasswordHistoryEntry> {
    let Some(history) = &entry.history else {
        return Vec::new();
    };
    let mut seen: Vec<&str> = entry.get_password().into_iter().collect();
    let mut out = Vec::new();
    for old in history.get_entries() {
        let Some(password) = old.get_password().filter(|p| !p.is_empty()) else {
            continue;
        };
        if seen.contains(&password) {
            continue;
        }
        seen.push(password);
        let replaced = old.times.last_modification.map_or(now, from_database_time);
        out.push(PasswordHistoryEntry {
            password: SecretText::from(password.to_owned()),
            replaced,
        });
    }
    out
}

/// Non-standard string fields, sorted by name for stable output.
fn custom_fields(entry: &Entry, item: &mut Item) {
    let mut names: Vec<&String> = entry
        .fields
        .keys()
        .filter(|k| !MAPPED.contains(&k.as_str()))
        .collect();
    names.sort();
    for name in names {
        if let Some(value) = entry.fields.get(name) {
            let kind = if value.is_protected() {
                CustomKind::Hidden
            } else {
                CustomKind::Text
            };
            push_custom(item, name, kind, Some(value.get()));
        }
    }
}

#[cfg(test)]
mod tests {
    mod keeagent;
    use keepass::config::{DatabaseConfig, KdfConfig};
    use keepass::db::Value;
    use rs_pass_model::VaultId;
    use secrecy::SecretString;

    use super::*;

    type TestResult = core::result::Result<(), Box<dyn std::error::Error>>;

    const OTP_URI: &str = "otpauth://totp/ACME:alice?secret=JBSWY3DPEHPK3PXP&issuer=ACME";

    fn options<'a>(
        password: Option<&'a SecretString>,
        keyfile: Option<&'a [u8]>,
    ) -> ImportOptions<'a> {
        ImportOptions {
            vault_id: VaultId::from_bytes([3; 16]),
            now: Timestamp(42),
            password,
            keyfile,
        }
    }

    fn fill_login(e: &mut Entry, title: &str, password: &str) {
        e.set_unprotected(TITLE, title);
        e.set_unprotected(USERNAME, "alice");
        e.set_protected(PASSWORD, password);
        e.set_unprotected(URL, "https://mail.example");
        e.set_unprotected(NOTES, "note text");
    }

    /// Root > Work > Mail (otp, custom, history, attachment); Root > Bank (seed TOTP);
    /// recycle bin with one entry.
    fn database() -> Database {
        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Aes { rounds: 1 };
        let mut db = Database::with_config(config);
        {
            let mut root = db.root_mut();
            let mut work = root.add_group();
            work.name = "Work".into();
            let mut mail_group = work.add_group();
            mail_group.name = "Mail".into();
            let mut entry = mail_group.add_entry();
            fill_login(&mut entry, "Webmail", "old-pass");
            entry.times.creation = Some(jiff::civil::date(1969, 12, 31).at(23, 59, 59, 0));
            entry.times.last_modification = Some(jiff::civil::date(1970, 1, 1).at(0, 0, 1, 0));
            let snapshot = (*entry).clone();
            entry
                .history
                .get_or_insert_with(Default::default)
                .add_entry(snapshot);
            entry.set_protected(PASSWORD, "new-pass");
            entry.times.last_modification = Some(jiff::civil::date(1970, 1, 1).at(0, 0, 2, 0));
            entry.set_unprotected(OTP, OTP_URI);
            entry.set_protected("PIN", "1234");
            entry.set_unprotected("Note2", "plain");
            entry.tags.push("starred".into());
            entry.add_attachment("scan.pdf", Value::unprotected(vec![1u8, 2, 3]));
        }
        {
            let mut root = db.root_mut();
            let mut bank = root.add_entry();
            fill_login(&mut bank, "Bank", "b");
            bank.set_protected(TOTP_SEED, "JBSWY3DPEHPK3PXP");
            bank.set_unprotected(TOTP_SETTINGS, "60;8");
        }
        let bin_id = {
            let mut root = db.root_mut();
            let mut bin = root.add_group();
            bin.name = "Recycle Bin".into();
            fill_login(&mut bin.add_entry(), "Old", "x");
            bin.id()
        };
        db.meta.recyclebin_uuid = Some(bin_id.uuid());
        db
    }

    fn saved(
        db: &Database,
        key: DatabaseKey,
    ) -> core::result::Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        db.save(&mut out, key)?;
        Ok(out)
    }

    fn by_title<'a>(items: &'a [Item], title: &str) -> core::result::Result<&'a Item, String> {
        items
            .iter()
            .find(|i| i.title == title)
            .ok_or_else(|| format!("no item {title}"))
    }

    #[test]
    fn imports_frozen_keepass_databases() -> TestResult {
        let fixtures: [(&[u8], &str, usize); 3] = [
            (
                include_bytes!("../tests/fixtures/keepass/legacy.kdb"),
                "foobar",
                5,
            ),
            (
                include_bytes!("../tests/fixtures/keepass/version-3.kdbx"),
                "demopass",
                6,
            ),
            (
                include_bytes!("../tests/fixtures/keepass/version-4.kdbx"),
                "demopass",
                1,
            ),
        ];
        for (bytes, password, count) in fixtures {
            let password = SecretString::from(password);
            let imported = crate::import(Format::KeePass, bytes, &options(Some(&password), None))?;
            assert_eq!(imported.items.len(), count);
        }
        Ok(())
    }

    #[test]
    fn kdbx_entries_map_to_logins_with_tags_totp_history() -> TestResult {
        let password = SecretString::from("pw");
        let bytes = saved(&database(), DatabaseKey::new().with_password("pw"))?;
        let imported = crate::import(Format::KeePass, &bytes, &options(Some(&password), None))?;
        assert_eq!(imported.items.len(), 3);
        let mail = by_title(&imported.items, "Webmail")?;
        assert_eq!(mail.tags, ["Work", "Mail", "starred"]);
        assert_eq!(mail.created, Timestamp(-1_000));
        assert_eq!(mail.modified, Timestamp(2_000));
        assert_eq!(
            mail.notes.as_ref().map(SecretText::expose),
            Some("note text")
        );
        let ItemKind::Login(login) = &mail.kind else {
            return Err("not a login".into());
        };
        assert_eq!(login.username.as_deref(), Some("alice"));
        assert_eq!(
            login.password.as_ref().map(SecretText::expose),
            Some("new-pass")
        );
        assert_eq!(
            login.urls.first().map(|u| u.url.as_str()),
            Some("https://mail.example")
        );
        assert_eq!(login.totp.as_ref().map(SecretText::expose), Some(OTP_URI));
        let old: Vec<&str> = login
            .password_history
            .iter()
            .map(|h| h.password.expose())
            .collect();
        assert_eq!(old, ["old-pass"]);
        assert_eq!(login.password_history[0].replaced, Timestamp(1_000));
        let custom: Vec<(&str, CustomKind)> = mail
            .custom
            .iter()
            .map(|c| (c.label.as_str(), c.kind))
            .collect();
        assert_eq!(
            custom,
            [("Note2", CustomKind::Text), ("PIN", CustomKind::Hidden)]
        );
        assert_eq!(
            mail.attachments
                .get("scan.pdf")
                .map(rs_pass_model::SecretBytes::expose),
            Some(&[1, 2, 3][..])
        );
        assert_eq!(mail.vault_id, VaultId::from_bytes([3; 16]));
        Ok(())
    }

    #[test]
    fn totp_seed_settings_and_recycle_bin() -> TestResult {
        let password = SecretString::from("pw");
        let bytes = saved(&database(), DatabaseKey::new().with_password("pw"))?;
        let imported = import(&bytes, &options(Some(&password), None))?;
        let bank = by_title(&imported.items, "Bank")?;
        let ItemKind::Login(login) = &bank.kind else {
            return Err("not a login".into());
        };
        let uri = login
            .totp
            .as_ref()
            .map(SecretText::expose)
            .unwrap_or_default();
        assert!(
            uri.contains("period=60") && uri.contains("digits=8"),
            "{uri}"
        );
        assert_eq!(bank.tags.len(), 0);
        assert_eq!(bank.deleted_at, None);
        let old = by_title(&imported.items, "Old")?;
        assert_eq!(old.deleted_at, Some(Timestamp(42)));
        assert_eq!(old.tags.len(), 0);
        Ok(())
    }

    #[test]
    fn wrong_password_is_reported() -> TestResult {
        let bytes = saved(&database(), DatabaseKey::new().with_password("pw"))?;
        let wrong = SecretString::from("nope");
        assert!(matches!(
            import(&bytes, &options(Some(&wrong), None)),
            Err(Error::WrongPassword)
        ));
        assert!(matches!(
            import(&bytes, &options(None, None)),
            Err(Error::PasswordRequired(Format::KeePass))
        ));
        Ok(())
    }

    #[test]
    fn keyfile_only_database_opens() -> TestResult {
        let keyfile: Vec<u8> = (0u8..=99).collect();
        let bytes = saved(
            &database(),
            DatabaseKey::new().with_keyfile(&mut keyfile.as_slice())?,
        )?;
        let imported = import(&bytes, &options(None, Some(&keyfile)))?;
        assert_eq!(imported.items.len(), 3);
        let other: Vec<u8> = (1u8..=100).collect();
        assert!(matches!(
            import(&bytes, &options(None, Some(&other))),
            Err(Error::WrongPassword)
        ));
        Ok(())
    }

    /// Default config is Argon2 at 1 MiB; iterations lowered for speed.
    fn argon2_bytes() -> core::result::Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut config = DatabaseConfig::default();
        if let KdfConfig::Argon2 { iterations, .. } = &mut config.kdf_config {
            *iterations = 1;
        }
        let mut db = Database::with_config(config);
        fill_login(&mut db.root_mut().add_entry(), "Mail", "pw");
        saved(&db, DatabaseKey::new().with_password("pw"))
    }

    #[test]
    fn argon2_database_within_caps_opens() -> TestResult {
        let password = SecretString::from("pw");
        let imported = import(&argon2_bytes()?, &options(Some(&password), None))?;
        assert_eq!(imported.items.len(), 1);
        Ok(())
    }

    #[test]
    fn argon2_memory_above_cap_is_refused_before_key_derivation() -> TestResult {
        let mut bytes = argon2_bytes()?;
        // Key "M" (len 1) followed by value length 8, then the memory value.
        let marker = [1, 0, 0, 0, b'M', 8, 0, 0, 0];
        let at = bytes
            .windows(marker.len())
            .position(|w| w == marker)
            .ok_or("no M entry in header")?
            + marker.len();
        bytes
            .get_mut(at..at + 8)
            .ok_or("short header")?
            .copy_from_slice(&(2u64 << 30).to_le_bytes());
        let password = SecretString::from("pw");
        assert!(matches!(
            import(&bytes, &options(Some(&password), None)),
            Err(Error::KdfLimit(Format::KeePass))
        ));
        Ok(())
    }

    #[test]
    fn garbage_is_parse_error() {
        let password = SecretString::from("pw");
        for bytes in [
            &b""[..],
            b"not a database at all",
            &[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0, 0],
        ] {
            assert!(matches!(
                import(bytes, &options(Some(&password), None)),
                Err(Error::Parse { .. })
            ));
        }
    }
}
