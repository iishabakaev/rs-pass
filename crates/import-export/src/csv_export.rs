//! Plain CSV export. Unencrypted: every secret in clear (`docs/product/import-export.md`).

use rs_pass_model::{CustomField, FieldRef, Item, ItemKind, ItemType, SecretText};
use zeroize::Zeroizing;

use crate::{Error, Format, Result};

pub(crate) const HEADER: [&str; 10] = [
    "type", "title", "username", "password", "urls", "totp", "notes", "tags", "favorite", "fields",
];

pub(crate) fn type_name(t: ItemType) -> &'static str {
    match t {
        ItemType::Login => "login",
        ItemType::Note => "note",
        ItemType::Card => "card",
        ItemType::Identity => "identity",
        ItemType::Totp => "totp",
        ItemType::SshKey => "ssh_key",
        ItemType::AgeKey => "age_key",
        ItemType::OpenbaoCredential => "openbao_credential",
        ItemType::BankAccount => "bank_account",
        ItemType::SoftwareLicense => "software_license",
        ItemType::CryptoWallet => "crypto_wallet",
        ItemType::Wifi => "wifi",
        ItemType::IdDocument => "id_document",
        ItemType::ApiCredential => "api_credential",
    }
}

/// Logins map to columns; other types put their fields into `fields` as `label: value` lines.
///
/// # Errors
/// [`Error::Parse`] only if the CSV writer fails.
pub fn export_csv(items: &[Item]) -> Result<Zeroizing<Vec<u8>>> {
    crate::operation_log::run("export", Format::RsPassCsv, || {
        let estimate = items.len() * 256;
        let mut out = Zeroizing::new(Vec::with_capacity(estimate));
        {
            let mut writer = csv::Writer::from_writer(&mut *out);
            writer.write_record(HEADER).map_err(|_| write_error())?;
            for item in items {
                let row = Zeroizing::new(row(item));
                writer.write_record(row.iter()).map_err(|_| write_error())?;
            }
            writer.flush().map_err(|_| write_error())?;
        }
        Ok(out)
    })
}

/// CSV with per-item warnings for files omitted by the text format.
///
/// # Errors
/// As [`export_csv`].
pub fn export_csv_with_warnings(items: &[Item]) -> Result<crate::Exported> {
    let bytes = export_csv(items)?;
    let warnings = items
        .iter()
        .filter(|item| !item.attachments.is_empty())
        .map(|item| crate::Warning {
            item: item.title.clone(),
            kind: crate::WarningKind::AttachmentsNotExported,
        })
        .collect();
    Ok(crate::Exported { bytes, warnings })
}

fn write_error() -> Error {
    Error::Parse {
        format: Format::RsPassCsv,
        reason: "CSV writer failed".to_owned(),
    }
}

fn row(item: &Item) -> Vec<String> {
    let mut fields: Vec<(String, String)> = kind_fields(&item.kind);
    fields.extend(
        item.custom
            .iter()
            .map(|f: &CustomField| (f.label.clone(), f.value.expose().to_owned())),
    );
    let (username, password, urls, totp, notes) = match &item.kind {
        ItemKind::Login(l) => (
            l.username.clone().unwrap_or_default(),
            expose(l.password.as_ref()),
            l.urls
                .iter()
                .map(|u| u.url.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            expose(l.totp.as_ref()),
            expose(item.notes.as_ref()),
        ),
        ItemKind::Note(n) => (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            n.body.expose().to_owned(),
        ),
        _ => (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            expose(item.notes.as_ref()),
        ),
    };
    let fields = fields
        .iter()
        .map(|(l, v)| format!("{l}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");
    vec![
        type_name(item.kind.item_type()).to_owned(),
        item.title.clone(),
        username,
        password,
        urls,
        totp,
        notes,
        item.tags.join("\n"),
        if item.favorite { "1" } else { "0" }.to_owned(),
        fields,
    ]
}

fn expose(s: Option<&SecretText>) -> String {
    s.map(|s| s.expose().to_owned()).unwrap_or_default()
}

/// Column label of each exported field key, in export order. Logins and notes have columns.
const fn labels(item_type: ItemType) -> &'static [(&'static str, &'static str)] {
    match item_type {
        ItemType::Login | ItemType::Note => &[],
        ItemType::Card => &[
            ("holder", "Holder"),
            ("number", "Number"),
            ("brand", "Brand"),
            ("expiry", "Expiry"),
            ("cvv", "CVV"),
            ("pin", "PIN"),
        ],
        ItemType::Identity => &[
            ("first_name", "First name"),
            ("middle_name", "Middle name"),
            ("last_name", "Last name"),
            ("email", "Email"),
            ("phone", "Phone"),
            ("company", "Company"),
            ("birth_date", "Birth date"),
            ("street", "Street"),
            ("city", "City"),
            ("region", "Region"),
            ("postal_code", "Postal code"),
            ("country", "Country"),
        ],
        ItemType::Totp => &[("uri", "URI")],
        ItemType::SshKey => &[
            ("private_key", "Private key"),
            ("public_key", "Public key"),
            ("fingerprint", "Fingerprint"),
            ("passphrase", "Passphrase"),
        ],
        ItemType::AgeKey => &[("identity", "Identity"), ("recipient", "Recipient")],
        ItemType::BankAccount => &[
            ("holder", "Account holder"),
            ("iban", "IBAN"),
            ("account", "Account number"),
            ("bic", "BIC"),
            ("routing", "Routing number"),
            ("pin", "PIN"),
        ],
        ItemType::SoftwareLicense => &[
            ("product", "Product"),
            ("key", "License key"),
            ("licensee", "Licensee"),
            ("version", "Version"),
            ("purchased", "Purchase date"),
        ],
        ItemType::ApiCredential => &[
            ("key", "API key"),
            ("secret", "API secret"),
            ("host", "Host"),
            ("expires", "Expiry date"),
        ],
        ItemType::IdDocument => &[
            ("kind", "Document type"),
            ("number", "Document number"),
            ("issuer", "Issuing authority"),
            ("issued", "Issue date"),
            ("expires", "Expiry date"),
        ],
        ItemType::Wifi => &[
            ("ssid", "Network name (SSID)"),
            ("password", "Password"),
            ("security", "Network security"),
            ("hidden", "Hidden network"),
        ],
        ItemType::CryptoWallet => &[
            ("seed_phrase", "Recovery phrase"),
            ("address", "Wallet address"),
            ("password", "Password"),
        ],
        ItemType::OpenbaoCredential => &[
            ("address", "Address"),
            ("namespace", "Namespace"),
            ("token", "Token"),
            ("role_id", "Role ID"),
            ("secret_id", "Secret ID"),
            ("unseal_share", "Unseal share"),
            ("recovery_share", "Recovery share"),
        ],
    }
}

/// `(label, value)` of the non-empty labeled fields; multi-line values are folded to one line.
pub(crate) fn kind_fields(kind: &ItemKind) -> Vec<(String, String)> {
    labels(kind.item_type())
        .iter()
        .filter_map(|&(key, label)| {
            let value = match kind.field(key)? {
                FieldRef::Text(v) => v?.to_owned(),
                FieldRef::Secret(v) => v?.expose().to_owned(),
                FieldRef::List(_) | FieldRef::Urls(_) => return None,
            };
            let value = match key {
                "street" => value.replace('\n', ", "),
                "private_key" => value.replace('\n', "\\n"),
                _ => value,
            };
            (!value.is_empty()).then(|| (label.to_owned(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rs_pass_model::{CustomKind, Login, Note, Timestamp, UrlMatch, UrlRule, VaultId};

    use super::*;
    use crate::draft::{custom, new_item};
    use crate::{ImportOptions, import};

    fn options() -> ImportOptions<'static> {
        ImportOptions {
            vault_id: VaultId::new_random(),
            now: Timestamp(1),
            password: None,
            keyfile: None,
        }
    }

    fn line() -> impl Strategy<Value = String> {
        "[^\n\r]{1,20}".prop_filter("no field separator", |s| !s.contains(": ") && s.trim() == s)
    }

    fn item_strategy() -> impl Strategy<Value = Item> {
        let login = (
            line(),
            proptest::option::of(line()),
            proptest::option::of(line()),
            proptest::collection::vec(line(), 0..3),
        )
            .prop_map(|(user, pw, notes, urls)| {
                let mut item = new_item(
                    &options(),
                    String::new(),
                    ItemKind::Login(Login {
                        username: Some(user),
                        password: pw.map(SecretText::from),
                        urls: urls
                            .into_iter()
                            .map(|url| UrlMatch {
                                url,
                                rule: UrlRule::Domain,
                            })
                            .collect(),
                        ..Login::default()
                    }),
                );
                item.notes = notes.map(SecretText::from);
                item
            });
        let note = "[^\r]{0,40}".prop_map(|body| {
            new_item(
                &options(),
                String::new(),
                ItemKind::Note(Note {
                    body: SecretText::from(body),
                }),
            )
        });
        (
            prop_oneof![login, note],
            line(),
            proptest::collection::vec(line(), 0..3),
            any::<bool>(),
            proptest::collection::vec((line(), line()), 0..3),
        )
            .prop_map(|(mut item, title, tags, favorite, fields)| {
                item.title = title;
                item.tags = tags;
                item.favorite = favorite;
                item.custom = fields
                    .iter()
                    .map(|(l, v)| custom(l, CustomKind::Hidden, v))
                    .collect();
                item
            })
    }

    proptest! {
        #[test]
        fn logins_and_notes_survive_csv_round_trip(items in proptest::collection::vec(item_strategy(), 0..8)) {
            let bytes = export_csv(&items)?;
            let back = import(Format::RsPassCsv, &bytes, &options())?;
            prop_assert!(back.warnings.is_empty());
            prop_assert_eq!(&*export_csv(&back.items)?, &*bytes);
        }
    }

    #[test]
    fn every_label_names_a_model_field() {
        for item_type in ItemType::ALL {
            for (key, _) in labels(item_type) {
                assert!(item_type.field_key(key).is_some(), "{item_type:?} {key}");
            }
        }
    }

    #[test]
    fn card_secrets_go_to_fields_column() -> Result<()> {
        let card = new_item(
            &options(),
            "Visa".into(),
            ItemKind::Card(rs_pass_model::Card {
                number: Some(SecretText::from("4111".to_owned())),
                ..Default::default()
            }),
        );
        let csv = String::from_utf8_lossy(&export_csv(&[card])?).into_owned();
        assert!(
            csv.lines()
                .nth(1)
                .is_some_and(|l| l.starts_with("card,Visa,") && l.ends_with("Number: 4111"))
        );
        Ok(())
    }
}
