//! 1Password `.1pux`: zip archive with an `export.data` JSON document.

use std::io::{Cursor, Read};

use rs_pass_model::{
    Address, ApiCredential, BankAccount, Card, CustomField, CustomKind, Identity, Item, ItemKind,
    Login, Note, PasswordHistoryEntry, SecretText, SoftwareLicense, SshKey, UrlMatch, UrlRule,
};
use zeroize::Zeroizing;

use crate::draft::{
    Warnings, custom, fallback_title, from_unix_secs, new_item, secret, secret_opt, text_opt,
};
use crate::{Error, Format, ImportOptions, Imported, Result, WarningKind, totp};

mod raw;

use raw::{AddressValue, Details, Export, Field, FieldValue, Overview, RawItem, Section};

const EXPORT_DATA: &str = "export.data";
/// Zip-bomb guard for the decompressed JSON.
const MAX_EXPORT_DATA: u64 = 256 * 1024 * 1024;

/// Section fields of one item; mappers take known ids, the rest become custom fields.
struct Fields(Vec<(Option<String>, Field)>);

impl Fields {
    fn new(sections: Vec<Section>) -> Self {
        Self(
            sections
                .into_iter()
                .flat_map(|s| {
                    let title = text_opt(s.title.as_deref());
                    s.fields.into_iter().map(move |f| (title.clone(), f))
                })
                .collect(),
        )
    }

    fn take(&mut self, id: &str) -> Option<FieldValue> {
        let pos = self
            .0
            .iter()
            .position(|(_, f)| f.id.as_deref() == Some(id))?;
        Some(self.0.remove(pos).1.value)
    }

    fn take_where(&mut self, pred: impl Fn(&FieldValue) -> bool) -> Option<FieldValue> {
        let pos = self.0.iter().position(|(_, f)| pred(&f.value))?;
        Some(self.0.remove(pos).1.value)
    }

    fn take_text(&mut self, id: &str) -> Option<String> {
        self.take(id)
            .and_then(|v| text_opt(plain(&v).as_deref().map(String::as_str)))
    }

    fn take_secret(&mut self, id: &str) -> Option<SecretText> {
        self.take(id)
            .and_then(|v| secret_opt(plain(&v).as_deref().map(String::as_str)))
    }

    /// Only consume a field if its type fits the template. A reused ID can still be a custom field.
    fn take_template<T>(&mut self, id: &str, read: fn(&Field) -> Option<T>) -> Option<T> {
        let (pos, value) = self.0.iter().enumerate().find_map(|(pos, (_, field))| {
            if field.id.as_deref() == Some(id) {
                read(field).map(|value| (pos, value))
            } else {
                None
            }
        })?;
        self.0.remove(pos);
        Some(value)
    }

    fn into_custom(self) -> Vec<CustomField> {
        self.0
            .into_iter()
            .filter_map(|(section, field)| {
                let (kind, value) = custom_value(&field.value)?;
                let label = field
                    .title
                    .or(field.id)
                    .unwrap_or_else(|| "field".to_owned());
                let kind = if field.guarded && kind != CustomKind::Totp {
                    CustomKind::Hidden
                } else {
                    kind
                };
                let mut out = custom(&label, kind, &value);
                out.section = section;
                Some(out)
            })
            .collect()
    }
}

/// Field value as text, `None` for structured values.
fn plain(value: &FieldValue) -> Option<Zeroizing<String>> {
    match value {
        FieldValue::String(s)
        | FieldValue::Concealed(s)
        | FieldValue::Totp(s)
        | FieldValue::CardNumber(s)
        | FieldValue::Other(s) => Some(s.clone()),
        FieldValue::Email(e) => e.clone().map(Zeroizing::new),
        FieldValue::Phone(s) | FieldValue::Url(s) | FieldValue::CardType(s) => {
            Some(Zeroizing::new(s.clone()))
        }
        FieldValue::Date(secs) => iso_date(*secs).map(Zeroizing::new),
        FieldValue::MonthYear(v) => month_year(*v).map(Zeroizing::new),
        FieldValue::Address(_) | FieldValue::SshKey(_) | FieldValue::Unknown => None,
    }
}

fn custom_value(value: &FieldValue) -> Option<(CustomKind, Zeroizing<String>)> {
    let kind = match value {
        FieldValue::Concealed(_) | FieldValue::CardNumber(_) | FieldValue::SshKey(_) => {
            CustomKind::Hidden
        }
        FieldValue::Totp(_) => CustomKind::Totp,
        FieldValue::Email(_) => CustomKind::Email,
        FieldValue::Phone(_) => CustomKind::Phone,
        FieldValue::Url(_) => CustomKind::Url,
        FieldValue::Date(_) => CustomKind::Date,
        FieldValue::Unknown => return None,
        _ => CustomKind::Text,
    };
    let text = match value {
        FieldValue::Address(a) => Some(Zeroizing::new(address_line(a))),
        FieldValue::SshKey(k) => k.private_key.clone(),
        other => plain(other),
    }?;
    (!text.is_empty()).then_some((kind, text))
}

fn address_line(a: &AddressValue) -> String {
    [&a.street, &a.city, &a.state, &a.zip, &a.country]
        .into_iter()
        .filter_map(|p| text_opt(p.as_deref()))
        .collect::<Vec<_>>()
        .join(", ")
}

fn iso_date(secs: i64) -> Option<String> {
    let ts = jiff::Timestamp::from_second(secs).ok()?;
    Some(ts.to_zoned(jiff::tz::TimeZone::UTC).date().to_string())
}

/// `202512` → `12/2025`.
fn month_year(value: i64) -> Option<String> {
    let (year, month) = (value / 100, value % 100);
    ((1..=12).contains(&month) && year > 0).then(|| format!("{month:02}/{year:04}"))
}

fn parse_error(reason: impl Into<String>) -> Error {
    Error::Parse {
        format: Format::OnePassword,
        reason: reason.into(),
    }
}

pub(crate) fn import(bytes: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    let json = read_export_data(bytes)?;
    from_export_data(&json, options)
}

fn read_export_data(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| parse_error("not a zip archive"))?;
    let file = archive
        .by_name(EXPORT_DATA)
        .map_err(|_| parse_error("missing export.data"))?;
    let mut out = Zeroizing::new(Vec::new());
    file.take(MAX_EXPORT_DATA + 1)
        .read_to_end(&mut out)
        .map_err(|_| parse_error("cannot decompress export.data"))?;
    if out.len() as u64 > MAX_EXPORT_DATA {
        return Err(parse_error("export.data larger than 256 MiB"));
    }
    Ok(out)
}

fn from_export_data(json: &[u8], options: &ImportOptions<'_>) -> Result<Imported> {
    let export: Export = serde_json::from_slice(json).map_err(|e| {
        parse_error(format!(
            "JSON {:?} error at line {} column {}",
            e.classify(),
            e.line(),
            e.column()
        ))
    })?;
    let mut warnings = Warnings::default();
    let mut items = Vec::new();
    let vaults = export.accounts.into_iter().flat_map(|a| a.vaults);
    for vault in vaults {
        let vault_name = text_opt(vault.attrs.name.as_deref());
        for raw in vault.items {
            let position = items.len() + warnings.0.len();
            if let Some(item) =
                convert(raw, vault_name.as_deref(), position, options, &mut warnings)
            {
                items.push(item);
            }
        }
    }
    Ok(Imported {
        items,
        warnings: warnings.0,
    })
}

fn urls(overview: &Overview) -> Vec<UrlMatch> {
    let mut out: Vec<UrlMatch> = overview
        .urls
        .iter()
        .filter_map(|u| text_opt(u.url.as_deref()))
        .map(|url| UrlMatch {
            url,
            rule: UrlRule::Domain,
        })
        .collect();
    if out.is_empty()
        && let Some(url) = text_opt(overview.url.as_deref())
    {
        out.push(UrlMatch {
            url,
            rule: UrlRule::Domain,
        });
    }
    out
}

fn convert(
    mut raw: RawItem,
    vault_name: Option<&str>,
    position: usize,
    options: &ImportOptions<'_>,
    warnings: &mut Warnings,
) -> Option<Item> {
    let urls = urls(&raw.overview);
    let title = fallback_title(
        raw.overview.title.as_deref(),
        urls.first().map(|u| u.url.as_str()),
        position,
    );
    let details = &mut raw.details;
    let notes = details.notes_plain.take();
    let mut fields = Fields::new(core::mem::take(&mut details.sections));
    let mut extra = Vec::new();
    let kind = match raw.category_uuid.as_str() {
        "001" | "005" => login(details, &mut fields, &mut extra, urls),
        "002" => ItemKind::Card(card(&mut fields)),
        "003" => ItemKind::Note(Note {
            body: secret(notes.as_deref().map_or("", String::as_str)),
        }),
        "004" => ItemKind::Identity(Box::new(identity(&mut fields))),
        "100" => ItemKind::SoftwareLicense(software_license(&mut fields)),
        "101" => ItemKind::BankAccount(bank_account(&mut fields)),
        "103" | "106" => {
            extra.extend(
                urls.into_iter()
                    .map(|url| custom("URL", CustomKind::Url, &url.url)),
            );
            ItemKind::IdDocument(id_document(&mut fields, &raw.category_uuid))
        }
        "109" => ItemKind::Wifi(rs_pass_model::Wifi {
            ssid: fields.take_template("network_name", |f| match &f.value {
                FieldValue::String(s) if !f.guarded => Some(s.to_string()),
                _ => None,
            }),
            password: fields.take_template("wireless_password", template_secret),
            security: fields.take_template("wireless_security", |f| match &f.value {
                FieldValue::String(s) | FieldValue::Other(s) if !f.guarded => text_opt(Some(s)),
                _ => None,
            }),
            hidden: None,
        }),
        "112" => {
            extra.extend(
                urls.into_iter()
                    .map(|url| custom("URL", CustomKind::Url, &url.url)),
            );
            ItemKind::ApiCredential(ApiCredential {
                key: fields.take_template("credential", template_secret),
                host: fields.take_template("hostname", template_text),
                expires: fields.take_template("expires", template_date),
                secret: None,
            })
        }
        "114" => ssh_key(&mut fields).map_or_else(
            || {
                warnings.push(&title, WarningKind::SshKeyWithoutPrivateKeyAsNote);
                note_from(notes.as_deref())
            },
            ItemKind::SshKey,
        ),
        "006" => {
            warnings.push(&title, WarningKind::DocumentSkipped);
            return None;
        }
        other => {
            warnings.push(
                &title,
                WarningKind::CategoryAsNote {
                    category: other.to_owned(),
                },
            );
            note_from(notes.as_deref())
        }
    };
    let mut item = new_item(options, title, kind);
    if !matches!(item.kind, ItemKind::Note(_)) {
        item.notes = secret_opt(notes.as_deref().map(String::as_str));
    }
    item.custom = extra;
    item.custom.extend(fields.into_custom());
    finish(&mut item, &raw, vault_name);
    Some(item)
}

fn note_from(notes: Option<&String>) -> ItemKind {
    ItemKind::Note(Note {
        body: secret(notes.map_or("", String::as_str)),
    })
}

/// Tags (1Password tags, vault name, archived state), favorite and timestamps.
fn finish(item: &mut Item, raw: &RawItem, vault_name: Option<&str>) {
    item.tags = raw
        .overview
        .tags
        .iter()
        .filter_map(|t| text_opt(Some(t)))
        .collect();
    if let Some(name) = vault_name {
        item.tags.push(name.to_owned());
    }
    if raw.state.as_deref() == Some("archived") {
        item.tags.push("archived".to_owned());
    }
    item.tags.dedup();
    item.favorite = raw.fav_index > 0;
    if raw.created_at > 0 {
        item.created = from_unix_secs(raw.created_at);
    }
    if raw.updated_at > 0 {
        item.modified = from_unix_secs(raw.updated_at);
    }
}

fn login(
    details: &Details,
    fields: &mut Fields,
    extra: &mut Vec<CustomField>,
    urls: Vec<UrlMatch>,
) -> ItemKind {
    let mut username = None;
    let mut password = details
        .password
        .as_deref()
        .and_then(|p| secret_opt(Some(p)));
    for field in &details.login_fields {
        let value = field.value.as_deref().map(String::as_str);
        match field.designation.as_deref() {
            Some("username") if username.is_none() => username = text_opt(value),
            Some("password") if password.is_none() => password = secret_opt(value),
            _ => {
                let kind = match field.field_type.as_deref() {
                    Some("P") => CustomKind::Hidden,
                    Some("E") => CustomKind::Email,
                    _ => CustomKind::Text,
                };
                if let Some(v) = value.filter(|v| !v.is_empty()) {
                    extra.push(custom(field.name.as_deref().unwrap_or("field"), kind, v));
                }
            }
        }
    }
    let totp = fields
        .take_where(|v| matches!(v, FieldValue::Totp(_)))
        .and_then(|v| plain(&v))
        .and_then(|raw| totp::to_uri(&raw, None, username.as_deref()));
    let password_history = details
        .password_history
        .iter()
        .filter_map(|h| {
            Some(PasswordHistoryEntry {
                password: secret_opt(h.value.as_deref().map(String::as_str))?,
                replaced: from_unix_secs(h.time),
            })
        })
        .collect();
    ItemKind::Login(Login {
        urls,
        username,
        password,
        totp,
        password_history,
        passkeys: Vec::new(),
        ..Login::default()
    })
}

fn card(fields: &mut Fields) -> Card {
    Card {
        holder: fields.take_text("cardholder"),
        brand: fields.take_text("type"),
        number: fields.take_secret("ccnum"),
        cvv: fields.take_secret("cvv"),
        expiry: fields.take_text("expiry"),
        pin: fields.take_secret("pin"),
        billing_address: None,
        dismissed: Vec::new(),
    }
}

fn template_text(field: &Field) -> Option<String> {
    match &field.value {
        FieldValue::String(text) if !field.guarded => text_opt(Some(text)),
        _ => None,
    }
}

fn template_secret(field: &Field) -> Option<SecretText> {
    match &field.value {
        FieldValue::String(text) | FieldValue::Concealed(text) => secret_opt(Some(text)),
        _ => None,
    }
}

fn template_date(field: &Field) -> Option<String> {
    match field.value {
        FieldValue::Date(seconds) if !field.guarded => iso_date(seconds),
        _ => None,
    }
}

fn id_document(fields: &mut Fields, category: &str) -> rs_pass_model::IdDocument {
    let (kind, authority) = if category == "106" {
        ("passport", "issuing_authority")
    } else {
        ("driver_license", "state")
    };
    rs_pass_model::IdDocument {
        kind: Some(kind.to_owned()),
        number: fields.take_template("number", template_secret),
        issuer: fields.take_template(authority, template_text),
        issued: fields.take_template("issue_date", template_date),
        expires: fields.take_template("expiry_date", template_date),
    }
}

fn software_license(fields: &mut Fields) -> SoftwareLicense {
    SoftwareLicense {
        product: None,
        key: fields.take_template("reg_code", template_secret),
        licensee: fields.take_template("reg_name", template_text),
        version: fields.take_template("product_version", template_text),
        purchased: fields.take_template("order_date", template_date),
    }
}

fn bank_account(fields: &mut Fields) -> BankAccount {
    BankAccount {
        holder: fields.take_template("owner", template_text),
        iban: fields.take_template("iban", template_secret),
        account: fields.take_template("accountNo", template_secret),
        bic: fields.take_template("swift", template_text),
        routing: fields.take_template("routingNo", template_text),
        pin: fields.take_template("telephonePin", template_secret),
    }
}

fn identity(fields: &mut Fields) -> Identity {
    let address = match fields.take("address") {
        Some(FieldValue::Address(a)) => Some(Address {
            street: text_opt(a.street.as_deref()),
            city: text_opt(a.city.as_deref()),
            region: text_opt(a.state.as_deref()),
            postal_code: text_opt(a.zip.as_deref()),
            country: text_opt(a.country.as_deref()),
        }),
        _ => None,
    };
    Identity {
        title: None,
        first_name: fields.take_text("firstname"),
        middle_name: fields.take_text("initial"),
        last_name: fields.take_text("lastname"),
        email: fields.take_text("email"),
        phone: fields.take_text("defphone"),
        company: fields.take_text("company"),
        birth_date: fields.take_text("birthdate"),
        address,
    }
}

fn ssh_key(fields: &mut Fields) -> Option<SshKey> {
    let FieldValue::SshKey(key) = fields.take_where(|v| matches!(v, FieldValue::SshKey(_)))? else {
        return None;
    };
    let meta = key.metadata;
    Some(SshKey {
        private_key: secret_opt(key.private_key.as_deref().map(String::as_str))?,
        public_key: meta.public_key.unwrap_or_default(),
        fingerprint: meta.fingerprint.unwrap_or_default(),
        algorithm: meta.key_type.unwrap_or_default(),
        passphrase: None,
        hosts: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use rs_pass_model::{Timestamp, VaultId};
    use zip::write::SimpleFileOptions;

    use super::*;

    fn options() -> ImportOptions<'static> {
        ImportOptions {
            vault_id: VaultId::from_bytes([3; 16]),
            now: Timestamp(42),
            password: None,
            keyfile: None,
        }
    }

    const EXPORT: &str = include_str!("../tests/fixtures/onepux_export.json");

    fn pux(json: &str) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("export.attributes", opts).ok();
        writer.write_all(b"{}").ok();
        writer.start_file(EXPORT_DATA, opts).ok();
        writer.write_all(json.as_bytes()).ok();
        writer.finish().map(Cursor::into_inner).unwrap_or_default()
    }

    fn imported() -> Result<Imported> {
        import(&pux(EXPORT), &options())
    }

    fn by_title<'a>(items: &'a [Item], title: &str) -> Option<&'a Item> {
        items.iter().find(|i| i.title == title)
    }

    #[test]
    fn login_maps_credentials_totp_history_and_extras() -> Result<()> {
        let out = imported()?;
        let item = by_title(&out.items, "Mail").ok_or_else(|| parse_error("missing"))?;
        let ItemKind::Login(login) = &item.kind else {
            return Err(parse_error("kind"));
        };
        assert_eq!(login.username.as_deref(), Some("alice"));
        assert_eq!(
            login.password.as_ref().map(SecretText::expose),
            Some("hunter2")
        );
        assert!(
            login
                .totp
                .as_ref()
                .is_some_and(|t| t.expose().contains("secret=JBSWY3DPEHPK3PXP"))
        );
        assert_eq!(login.password_history.len(), 1);
        assert_eq!(
            login.urls.first().map(|u| u.url.as_str()),
            Some("https://mail.example")
        );
        assert_eq!(
            item.notes.as_ref().map(SecretText::expose),
            Some("login note")
        );
        assert_eq!(item.tags, ["work", "Personal"]);
        assert!(item.favorite);
        assert_eq!(item.created, Timestamp(1_700_000_000_000));
        let labels: Vec<_> = item
            .custom
            .iter()
            .map(|c| (c.label.as_str(), c.kind))
            .collect();
        assert_eq!(
            labels,
            [
                ("pin", CustomKind::Hidden),
                ("Recovery", CustomKind::Hidden)
            ]
        );
        assert_eq!(
            item.custom.get(1).and_then(|c| c.section.as_deref()),
            Some("Security")
        );
        Ok(())
    }

    #[test]
    fn card_and_identity_fields_are_mapped() -> Result<()> {
        let out = imported()?;
        let card = by_title(&out.items, "Visa").map(|i| (&i.kind, &i.custom));
        let Some((ItemKind::Card(c), custom)) = card else {
            return Err(parse_error("card"));
        };
        assert_eq!(c.expiry.as_deref(), Some("12/2025"));
        assert_eq!(c.brand.as_deref(), Some("visa"));
        assert_eq!(
            c.number.as_ref().map(SecretText::expose),
            Some("4111111111111111")
        );
        assert_eq!(c.last4().as_deref(), Some("1111"));
        assert_eq!(custom.first().map(|f| f.label.as_str()), Some("Bank"));
        let id = by_title(&out.items, "Me").map(|i| &i.kind);
        let Some(ItemKind::Identity(id)) = id else {
            return Err(parse_error("identity"));
        };
        assert_eq!(id.first_name.as_deref(), Some("Alice"));
        assert_eq!(id.birth_date.as_deref(), Some("2000-01-01"));
        assert_eq!(id.email.as_deref(), Some("a@example.com"));
        assert_eq!(
            id.address.as_ref().and_then(|a| a.region.as_deref()),
            Some("CA")
        );
        Ok(())
    }

    #[test]
    fn passport_and_driver_license_keep_numbers_and_unmapped_fields() -> Result<()> {
        let source = r#"{"accounts":[{"vaults":[{"items":[
            {"categoryUuid":"106","overview":{"title":"Passport"},"details":{"sections":[{"fields":[
                {"id":"number","value":{"string":"TEST-P"}},
                {"id":"issuing_authority","value":{"string":"Passport Office"}},
                {"id":"issue_date","value":{"date":946728000}},
                {"id":"fullname","value":{"string":"Test Name"}}]}]}},
            {"categoryUuid":"103","overview":{"title":"License"},"details":{"sections":[{"fields":[
                {"id":"number","value":{"concealed":"TEST-L"}},
                {"id":"state","value":{"string":"Office B"}}]}]}}
        ]}]}]}"#;
        let out = import(&pux(source), &options())?;
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(out.items.len(), 2);
        for (title, kind, number, authority) in [
            ("Passport", "passport", "TEST-P", "Passport Office"),
            ("License", "driver_license", "TEST-L", "Office B"),
        ] {
            let item = by_title(&out.items, title).ok_or_else(|| parse_error("item"))?;
            let ItemKind::IdDocument(doc) = &item.kind else {
                return Err(parse_error("kind"));
            };
            assert_eq!(doc.kind.as_deref(), Some(kind));
            assert_eq!(doc.number.as_ref().map(SecretText::expose), Some(number));
            assert_eq!(doc.issuer.as_deref(), Some(authority));
            if kind == "passport" {
                assert_eq!(doc.issued.as_deref(), Some("2000-01-01"));
                assert!(item.custom.iter().any(|f| f.value.expose() == "Test Name"));
            }
        }
        Ok(())
    }

    #[test]
    fn bank_and_license_templates_preserve_guarded_and_unmapped_fields() -> Result<()> {
        let json = r#"{"accounts":[{"vaults":[{"items":[
            {"categoryUuid":"101","overview":{"title":"Bank"},"details":{"sections":[
                {"title":"Main","fields":[
                    {"id":"owner","value":{"string":"A. Example"}},
                    {"id":"iban","value":{"string":"EX0001"}},
                    {"id":"accountNo","value":{"string":"000023"}},
                    {"id":"swift","value":{"string":"EXBANK"}},
                    {"id":"routingNo","value":{"string":"001"}},
                    {"id":"telephonePin","value":{"concealed":"0123"}},
                    {"id":"backup","title":"swift","value":{"concealed":"spare"}}
                ]}]}},
            {"categoryUuid":"100","overview":{"title":"App"},"details":{"sections":[
                {"fields":[
                    {"id":"reg_code","guarded":true,"value":{"string":"KEY"}},
                    {"id":"reg_name","value":{"string":"Licensee"}},
                    {"id":"product_version","guarded":true,"value":{"string":"private"}},
                    {"id":"product_version","value":{"string":"3.0"}},
                    {"id":"order_date","value":{"date":946728000}},
                    {"id":"activation_otp","guarded":true,"value":{"totp":"otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP"}}
                ]}]}}
        ]}]}]}"#;
        let out = import(&pux(json), &options())?;
        assert_eq!(out.warnings, Vec::<crate::Warning>::new());
        let [bank, license] = out.items.as_slice() else {
            return Err(parse_error("missing items"));
        };
        let (ItemKind::BankAccount(b), ItemKind::SoftwareLicense(s)) = (&bank.kind, &license.kind)
        else {
            return Err(parse_error("item categories"));
        };
        assert_eq!(b.holder.as_deref(), Some("A. Example"));
        assert_eq!(b.iban.as_ref().map(SecretText::expose), Some("EX0001"));
        assert_eq!(b.account.as_ref().map(SecretText::expose), Some("000023"));
        assert_eq!(b.bic.as_deref(), Some("EXBANK"));
        assert_eq!(b.routing.as_deref(), Some("001"));
        assert_eq!(b.pin.as_ref().map(SecretText::expose), Some("0123"));
        assert_eq!(s.key.as_ref().map(SecretText::expose), Some("KEY"));
        assert_eq!(s.licensee.as_deref(), Some("Licensee"));
        assert_eq!(s.version.as_deref(), Some("3.0"));
        assert_eq!(s.purchased.as_deref(), Some("2000-01-01"));
        assert!(s.product.is_none());
        let [backup] = bank.custom.as_slice() else {
            return Err(parse_error("missing bank custom field"));
        };
        let [version, otp] = license.custom.as_slice() else {
            return Err(parse_error("missing license custom fields"));
        };
        assert_eq!(otp.kind, CustomKind::Totp);
        assert_eq!(otp.label, "activation_otp");
        for (field, label, value) in [
            (backup, "swift", "spare"),
            (version, "product_version", "private"),
        ] {
            assert_eq!(field.kind, CustomKind::Hidden);
            assert_eq!(field.label, label);
            assert_eq!(field.value.expose(), value);
        }
        Ok(())
    }

    #[test]
    fn notes_api_credentials_documents_and_ssh_keys() -> Result<()> {
        let out = imported()?;
        let diary = by_title(&out.items, "Diary").ok_or_else(|| parse_error("diary"))?;
        assert!(matches!(&diary.kind, ItemKind::Note(n) if n.body.expose() == "dear diary"));
        assert!(diary.notes.is_none());
        assert!(diary.tags.contains(&"archived".to_owned()));
        let api = by_title(&out.items, "API").ok_or_else(|| parse_error("api"))?;
        assert!(
            matches!(&api.kind, ItemKind::ApiCredential(k) if k.key.as_ref().map(SecretText::expose) == Some("k3y"))
        );
        assert_eq!(api.custom.len(), 1);
        assert!(by_title(&out.items, "Passport scan").is_none());
        let ssh = by_title(&out.items, "Server").map(|i| &i.kind);
        assert!(matches!(ssh, Some(ItemKind::SshKey(k)) if k.public_key == "ssh-ed25519 AAAA"));
        let messages: Vec<_> = out.warnings.iter().map(|w| w.item.as_str()).collect();
        assert_eq!(messages, ["Passport scan"]);
        assert_eq!(out.items.len(), 6);
        Ok(())
    }

    #[test]
    fn garbage_is_parse_error_without_content() {
        let err = import(b"secret-garbage", &options()).err();
        assert!(matches!(&err, Some(Error::Parse { reason, .. }) if reason == "not a zip archive"));
        let err = import(&pux("{\"accounts\": \"hunter2\"}"), &options()).err();
        assert!(matches!(&err, Some(Error::Parse { reason, .. }) if !reason.contains("hunter2")));
    }

    #[test]
    fn archive_without_export_data_is_rejected() {
        let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
        writer
            .start_file("other", SimpleFileOptions::default())
            .ok();
        let bytes = writer.finish().map(Cursor::into_inner).unwrap_or_default();
        let err = import(&bytes, &options()).err();
        assert!(
            matches!(&err, Some(Error::Parse { reason, .. }) if reason == "missing export.data")
        );
    }

    #[test]
    fn month_year_and_dates_format() {
        assert_eq!(month_year(202_512).as_deref(), Some("12/2025"));
        assert_eq!(month_year(202_513), None);
        assert_eq!(iso_date(0).as_deref(), Some("1970-01-01"));
    }
}
