//! Header-driven CSV import: Bitwarden, Chrome, Firefox, Apple Passwords, rs-pass CSV.

use rs_pass_model::{CustomKind, Item, ItemKind, Login, Note, Timestamp, UrlMatch, UrlRule};

use crate::draft::{Warnings, fallback_title, new_item, push_custom, secret, secret_opt, text_opt};
use crate::{Error, Format, ImportOptions, Imported, Result, WarningKind, totp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Title,
    Url,
    Username,
    Password,
    Notes,
    Totp,
    Folder,
    Tags,
    Favorite,
    Type,
    Fields,
    Created,
    Modified,
    Ignored,
    Custom,
}

fn role(header: &str) -> Role {
    match header.trim().to_ascii_lowercase().as_str() {
        "name" | "title" => Role::Title,
        "url" | "urls" | "login_uri" | "website" => Role::Url,
        "username" | "login_username" => Role::Username,
        "password" | "login_password" => Role::Password,
        "note" | "notes" | "extra" => Role::Notes,
        "totp" | "login_totp" | "otpauth" => Role::Totp,
        "folder" | "grouping" => Role::Folder,
        "tags" => Role::Tags,
        "favorite" | "fav" => Role::Favorite,
        "type" => Role::Type,
        "fields" => Role::Fields,
        "timecreated" => Role::Created,
        "timepasswordchanged" => Role::Modified,
        "httprealm" | "formactionorigin" | "guid" | "timelastused" | "reprompt" => Role::Ignored,
        _ => Role::Custom,
    }
}

/// One CSV row split by role.
#[derive(Default)]
struct Row<'a> {
    title: Option<&'a str>,
    urls: Vec<&'a str>,
    username: Option<&'a str>,
    password: Option<&'a str>,
    notes: Option<&'a str>,
    totp: Option<&'a str>,
    tags: Vec<&'a str>,
    favorite: bool,
    kind: Option<&'a str>,
    fields: Option<&'a str>,
    created: Option<Timestamp>,
    modified: Option<Timestamp>,
    custom: Vec<(&'a str, &'a str)>,
}

fn csv_error(format: Format, e: &csv::Error) -> Error {
    let reason = e.position().map_or_else(
        || "malformed CSV".to_owned(),
        |p| format!("malformed CSV at line {}", p.line()),
    );
    Error::Parse { format, reason }
}

pub(crate) fn import(
    format: Format,
    bytes: &[u8],
    options: &ImportOptions<'_>,
) -> Result<Imported> {
    let mut reader = csv::ReaderBuilder::new().flexible(true).from_reader(bytes);
    let roles: Vec<(Role, String)> = reader
        .headers()
        .map_err(|e| csv_error(format, &e))?
        .iter()
        .map(|h| (role(h), h.trim().to_owned()))
        .collect();
    if !roles
        .iter()
        .any(|(r, _)| matches!(r, Role::Password | Role::Notes))
    {
        return Err(Error::Parse {
            format,
            reason: "no password or notes column".to_owned(),
        });
    }
    let mut warnings = Warnings::default();
    let mut items = Vec::new();
    for (position, record) in reader.records().enumerate() {
        let record = record.map_err(|e| csv_error(format, &e))?;
        let row = split(&roles, &record, format == Format::BitwardenCsv);
        items.push(map_row(&row, position, options, &mut warnings));
    }
    Ok(Imported {
        items,
        warnings: warnings.0,
    })
}

fn split<'a>(
    roles: &'a [(Role, String)],
    record: &'a csv::StringRecord,
    comma_urls: bool,
) -> Row<'a> {
    let mut row = Row::default();
    for ((role, header), value) in roles.iter().zip(record.iter()) {
        if value.is_empty() {
            continue;
        }
        match role {
            Role::Title => row.title = Some(value),
            Role::Url => row.urls.extend(
                value
                    .split(|c| c == '\n' || (comma_urls && c == ','))
                    .map(str::trim)
                    .filter(|u| !u.is_empty()),
            ),
            Role::Username => row.username = Some(value),
            Role::Password => row.password = Some(value),
            Role::Notes => row.notes = Some(value),
            Role::Totp => row.totp = Some(value),
            Role::Folder | Role::Tags => row
                .tags
                .extend(value.lines().map(str::trim).filter(|t| !t.is_empty())),
            Role::Favorite => row.favorite = matches!(value.trim(), "1" | "true" | "yes" | "TRUE"),
            Role::Type => row.kind = Some(value),
            Role::Fields => row.fields = Some(value),
            Role::Created => row.created = value.trim().parse().ok().map(Timestamp),
            Role::Modified => row.modified = value.trim().parse().ok().map(Timestamp),
            Role::Ignored => {}
            Role::Custom => row.custom.push((header.as_str(), value)),
        }
    }
    row
}

fn map_row(
    row: &Row<'_>,
    position: usize,
    options: &ImportOptions<'_>,
    warnings: &mut Warnings,
) -> Item {
    let title = fallback_title(row.title, row.urls.first().copied(), position);
    let kind_name = row.kind.map(|k| k.trim().to_ascii_lowercase());
    let kind = match kind_name.as_deref() {
        None | Some("login") => ItemKind::Login(login(row, &title, warnings)),
        Some(other) => {
            if other != "note" {
                warnings.push(
                    &title,
                    WarningKind::TypeAsNote {
                        kind: other.to_owned(),
                    },
                );
            }
            ItemKind::Note(Note {
                body: secret(row.notes.unwrap_or_default()),
            })
        }
    };
    let is_login = matches!(kind, ItemKind::Login(_));
    let mut item = new_item(options, title, kind);
    if is_login {
        item.notes = secret_opt(row.notes);
    }
    item.tags = row.tags.iter().map(|t| (*t).to_owned()).collect();
    item.favorite = row.favorite;
    item.created = row.created.unwrap_or(options.now);
    item.modified = row.modified.unwrap_or(item.created).max(item.created);
    for line in row.fields.into_iter().flat_map(str::lines) {
        let (label, value) = line.split_once(": ").unwrap_or(("Field", line));
        push_custom(&mut item, label, CustomKind::Hidden, Some(value));
    }
    for (label, value) in &row.custom {
        push_custom(&mut item, label, CustomKind::Text, Some(value));
    }
    item
}

fn login(row: &Row<'_>, title: &str, warnings: &mut Warnings) -> Login {
    let totp = row.totp.and_then(|raw| {
        let uri = totp::to_uri(raw, Some(title), row.username);
        if uri.is_none() {
            warnings.push(title, WarningKind::UnrecognizedTotpSkipped);
        }
        uri
    });
    Login {
        urls: row
            .urls
            .iter()
            .map(|u| UrlMatch {
                url: (*u).to_owned(),
                rule: UrlRule::Domain,
            })
            .collect(),
        username: text_opt(row.username),
        password: secret_opt(row.password),
        totp,
        password_history: Vec::new(),
        passkeys: Vec::new(),
        ..Login::default()
    }
}

#[cfg(test)]
mod tests {
    use rs_pass_model::{SecretText, VaultId};

    use super::*;

    fn options() -> ImportOptions<'static> {
        ImportOptions {
            vault_id: VaultId::new_random(),
            now: Timestamp(7),
            password: None,
            keyfile: None,
        }
    }

    fn login_of(item: &Item) -> Option<&Login> {
        match &item.kind {
            ItemKind::Login(l) => Some(l),
            _ => None,
        }
    }

    #[test]
    fn chrome_rows_become_logins() -> Result<()> {
        let out = import(
            Format::ChromeCsv,
            include_bytes!("../tests/fixtures/chrome.csv"),
            &options(),
        )?;
        assert_eq!(out.items.len(), 2);
        let first = out.items.first().ok_or(Error::WrongPassword)?;
        assert_eq!(first.title, "example.com");
        let l = login_of(first).ok_or(Error::WrongPassword)?;
        assert_eq!(l.username.as_deref(), Some("alice"));
        assert_eq!(l.password.as_ref().map(SecretText::expose), Some("p,a\"ss"));
        assert_eq!(
            first.notes.as_ref().map(SecretText::expose),
            Some("line1\nline2")
        );
        Ok(())
    }

    #[test]
    fn firefox_uses_host_title_and_times() -> Result<()> {
        let out = import(
            Format::FirefoxCsv,
            include_bytes!("../tests/fixtures/firefox.csv"),
            &options(),
        )?;
        let item = out.items.first().ok_or(Error::WrongPassword)?;
        assert_eq!(item.title, "accounts.example.org");
        assert_eq!(item.created, Timestamp(1_700_000_000_000));
        assert_eq!(item.modified, Timestamp(1_700_000_500_000));
        assert!(item.custom.is_empty());
        Ok(())
    }

    #[test]
    fn apple_otpauth_column_maps_to_totp() -> Result<()> {
        let out = import(
            Format::AppleCsv,
            include_bytes!("../tests/fixtures/apple.csv"),
            &options(),
        )?;
        let item = out.items.first().ok_or(Error::WrongPassword)?;
        assert_eq!(item.title, "Bank");
        assert!(login_of(item).and_then(|l| l.totp.as_ref()).is_some());
        Ok(())
    }

    #[test]
    fn bitwarden_csv_maps_notes_folders_fields() -> Result<()> {
        let out = import(
            Format::BitwardenCsv,
            include_bytes!("../tests/fixtures/bitwarden.csv"),
            &options(),
        )?;
        assert_eq!(out.items.len(), 2);
        let login = out
            .items
            .iter()
            .find(|i| i.title == "Mail")
            .ok_or(Error::WrongPassword)?;
        assert_eq!(login.tags, ["Work"]);
        assert!(login.favorite);
        assert_eq!(login_of(login).map(|l| l.urls.len()), Some(2));
        assert_eq!(login.custom.len(), 2);
        let note = out
            .items
            .iter()
            .find(|i| i.title == "Wifi")
            .ok_or(Error::WrongPassword)?;
        assert!(matches!(&note.kind, ItemKind::Note(n) if n.body.expose() == "pw: abc"));
        Ok(())
    }

    #[test]
    fn rejects_csv_without_secret_columns() {
        assert!(import(Format::ChromeCsv, b"a,b\n1,2\n", &options()).is_err());
    }

    #[test]
    fn unknown_columns_become_custom_fields() -> Result<()> {
        let out = import(
            Format::ChromeCsv,
            b"name,password,Security question\nX,pw,first pet\n",
            &options(),
        )?;
        let item = out.items.first().ok_or(Error::WrongPassword)?;
        assert_eq!(
            item.custom.first().map(|f| f.label.as_str()),
            Some("Security question")
        );
        Ok(())
    }
}
