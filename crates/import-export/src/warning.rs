//! What an import or lossy export skipped or changed. `Display` is the English text;
//! UIs translate by [`WarningKind::code`] with [`WarningKind::detail`] interpolated.

use core::fmt;

/// Something that was skipped or changed. Never holds secret values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// Title of the source entry, or its position if untitled.
    pub item: String,
    pub kind: WarningKind,
}

/// One variant per message. Parameters are type names, labels, RP IDs or fixed reasons.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WarningKind {
    // Import: Bitwarden, 1Password, CSV, KeePass.
    SshKeyWithoutPrivateKeySkipped,
    SshKeyWithoutPrivateKeyAsNote,
    UnknownItemType { kind: String },
    LinkedFieldSkipped { label: String },
    UnrecognizedTotpSkipped,
    UnknownUrlMatchAsDomain,
    DocumentSkipped,
    CategoryAsNote { category: String },
    TypeAsNote { kind: String },
    RecycleBinToTrash,
    AttachmentsNotImported,
    AttachmentsNotExported,
    UnrecognizedTotpKeptHidden,
    TotpSettingsIgnored,
    // Import: CXF.
    UnknownCustomFieldAsText,
    SshKeyNotImported { reason: &'static str },
    TotpNotImported { reason: &'static str },
    AdditionalKeyNotImported,
    AttachmentNotImported,
    ItemLinkNotImported,
    UnknownCredentialSkipped { kind: String },
    UnknownCredentialAsCustomFields { kind: String },
    ExtensionsNotImported,
    PasskeyUnsupported,
    PasskeyExtensionsNotImported,
    // Export: CXF.
    UrlRulesNotExported,
    PasswordHistoryNotExported,
    PasskeyCounterNotExported { rp_id: String },
    TotpExportedAsCustomField { reason: &'static str },
    CardExpiryNotExported,
    BillingAddressNotExported,
    CustomFieldsExportedAsText,
    SshHostsNotExported,
    SshKeyExportedDecrypted,
    SshKeyNotExported { reason: &'static str },
    NoCxfType,
}

impl WarningKind {
    /// Stable `snake_case` variant name.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::SshKeyWithoutPrivateKeySkipped => "ssh_key_without_private_key_skipped",
            Self::SshKeyWithoutPrivateKeyAsNote => "ssh_key_without_private_key_as_note",
            Self::UnknownItemType { .. } => "unknown_item_type",
            Self::LinkedFieldSkipped { .. } => "linked_field_skipped",
            Self::UnrecognizedTotpSkipped => "unrecognized_totp_skipped",
            Self::UnknownUrlMatchAsDomain => "unknown_url_match_as_domain",
            Self::DocumentSkipped => "document_skipped",
            Self::CategoryAsNote { .. } => "category_as_note",
            Self::TypeAsNote { .. } => "type_as_note",
            Self::RecycleBinToTrash => "recycle_bin_to_trash",
            Self::AttachmentsNotImported => "attachments_not_imported",
            Self::AttachmentsNotExported => "attachments_not_exported",
            Self::UnrecognizedTotpKeptHidden => "unrecognized_totp_kept_hidden",
            Self::TotpSettingsIgnored => "totp_settings_ignored",
            Self::UnknownCustomFieldAsText => "unknown_custom_field_as_text",
            Self::SshKeyNotImported { .. } => "ssh_key_not_imported",
            Self::TotpNotImported { .. } => "totp_not_imported",
            Self::AdditionalKeyNotImported => "additional_key_not_imported",
            Self::AttachmentNotImported => "attachment_not_imported",
            Self::ItemLinkNotImported => "item_link_not_imported",
            Self::UnknownCredentialSkipped { .. } => "unknown_credential_skipped",
            Self::UnknownCredentialAsCustomFields { .. } => "unknown_credential_as_custom_fields",
            Self::ExtensionsNotImported => "extensions_not_imported",
            Self::PasskeyUnsupported => "passkey_unsupported",
            Self::PasskeyExtensionsNotImported => "passkey_extensions_not_imported",
            Self::UrlRulesNotExported => "url_rules_not_exported",
            Self::PasswordHistoryNotExported => "password_history_not_exported",
            Self::PasskeyCounterNotExported { .. } => "passkey_counter_not_exported",
            Self::TotpExportedAsCustomField { .. } => "totp_exported_as_custom_field",
            Self::CardExpiryNotExported => "card_expiry_not_exported",
            Self::BillingAddressNotExported => "billing_address_not_exported",
            Self::CustomFieldsExportedAsText => "custom_fields_exported_as_text",
            Self::SshHostsNotExported => "ssh_hosts_not_exported",
            Self::SshKeyExportedDecrypted => "ssh_key_exported_decrypted",
            Self::SshKeyNotExported { .. } => "ssh_key_not_exported",
            Self::NoCxfType => "no_cxf_type",
        }
    }

    /// The variant's parameter, unquoted.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::UnknownItemType { kind }
            | Self::TypeAsNote { kind }
            | Self::UnknownCredentialSkipped { kind }
            | Self::UnknownCredentialAsCustomFields { kind } => Some(kind),
            Self::LinkedFieldSkipped { label } => Some(label),
            Self::CategoryAsNote { category } => Some(category),
            Self::PasskeyCounterNotExported { rp_id } => Some(rp_id),
            Self::SshKeyNotImported { reason }
            | Self::TotpNotImported { reason }
            | Self::TotpExportedAsCustomField { reason }
            | Self::SshKeyNotExported { reason } => Some(reason),
            _ => None,
        }
    }

    fn text(&self) -> &'static str {
        match self {
            Self::SshKeyWithoutPrivateKeySkipped => "SSH key without private key skipped",
            Self::SshKeyWithoutPrivateKeyAsNote => "SSH key without private key imported as note",
            Self::UnrecognizedTotpSkipped => "unrecognized TOTP value skipped",
            Self::UnknownUrlMatchAsDomain => "unknown URL match type imported as domain match",
            Self::DocumentSkipped => "documents are not supported; skipped",
            Self::RecycleBinToTrash => "in KeePass recycle bin; imported to trash",
            Self::AttachmentsNotImported => "attachments not imported",
            Self::AttachmentsNotExported => {
                "attachments omitted; encrypted native export includes them"
            }
            Self::UnrecognizedTotpKeptHidden => "unrecognized TOTP value kept as hidden field",
            Self::TotpSettingsIgnored => "unreadable TOTP settings ignored",
            Self::UnknownCustomFieldAsText => "custom field of unknown type imported as text",
            Self::AdditionalKeyNotImported => "additional key in the same item not imported",
            Self::AttachmentNotImported => "attachment not imported",
            Self::ItemLinkNotImported => "link to another item not imported",
            Self::ExtensionsNotImported => "item extensions (e.g. sharing) not imported",
            Self::PasskeyUnsupported => {
                "passkey skipped: expected a P-256 or Ed25519 key, RP ID and credential ID"
            }
            Self::PasskeyExtensionsNotImported => {
                "passkey extension data (PRF, credBlob, largeBlob) not imported"
            }
            Self::UrlRulesNotExported => {
                "URL match rules are not part of CXF; imported back as domain match"
            }
            Self::PasswordHistoryNotExported => "password history not exported",
            Self::CardExpiryNotExported => "card expiry not in MM/YYYY form; not exported",
            Self::BillingAddressNotExported => "billing address link not exported",
            Self::CustomFieldsExportedAsText => {
                "URL, phone and TOTP custom fields exported as text"
            }
            Self::SshHostsNotExported => "SSH host patterns not exported",
            Self::SshKeyExportedDecrypted => "SSH key exported decrypted, without its passphrase",
            Self::NoCxfType => "no CXF type for this item; exported as custom fields",
            // Parameterized: formatted in `Display`.
            _ => "",
        }
    }
}

impl fmt::Display for WarningKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownItemType { kind } => write!(f, "unknown item type {kind} skipped"),
            Self::LinkedFieldSkipped { label } => write!(f, "linked field {label:?} skipped"),
            Self::CategoryAsNote { category } => write!(f, "category {category} imported as note"),
            Self::TypeAsNote { kind } => write!(f, "type {kind:?} imported as note"),
            Self::SshKeyNotImported { reason } => write!(f, "SSH key not imported: {reason}"),
            Self::TotpNotImported { reason } => write!(f, "TOTP not imported: {reason}"),
            Self::UnknownCredentialSkipped { kind } => {
                write!(f, "unknown credential type {kind:?} skipped")
            }
            Self::UnknownCredentialAsCustomFields { kind } => {
                write!(
                    f,
                    "unknown credential type {kind:?} imported as custom fields"
                )
            }
            Self::PasskeyCounterNotExported { rp_id } => write!(
                f,
                "passkey for {rp_id} not exported: CXF allows only passkeys whose signature counter is 0"
            ),
            Self::TotpExportedAsCustomField { reason } => {
                write!(f, "TOTP exported as a custom field: {reason}")
            }
            Self::SshKeyNotExported { reason } => write!(f, "SSH key not exported: {reason}"),
            _ => f.write_str(self.text()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::WarningKind;

    #[test]
    fn display_quotes_labels_and_detail_does_not() {
        let kind = WarningKind::LinkedFieldSkipped {
            label: "PIN".into(),
        };
        assert_eq!(kind.to_string(), "linked field \"PIN\" skipped");
        assert_eq!(
            (kind.code(), kind.detail()),
            ("linked_field_skipped", Some("PIN"))
        );
        assert_eq!(WarningKind::NoCxfType.detail(), None);
    }
}
