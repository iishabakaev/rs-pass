import type { I18n, MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import type { ImportResult } from "@/lib/backend";

type ImportWarning = ImportResult["warnings"][number];

/** By `WarningKind::code` (crates/import-export); `{detail}` is the warning's parameter. */
const MESSAGES: Record<string, MessageDescriptor> = {
  ssh_key_without_private_key_skipped: msg`SSH key without private key skipped.`,
  ssh_key_without_private_key_as_note: msg`SSH key without private key imported as a note.`,
  unknown_item_type: msg({ message: "Unknown item type {detail} skipped." }),
  linked_field_skipped: msg({ message: "Linked field “{detail}” skipped." }),
  unrecognized_totp_skipped: msg`Unrecognized TOTP value skipped.`,
  unknown_url_match_as_domain: msg`Unknown URL match rule imported as base domain.`,
  document_skipped: msg`Documents are not supported; skipped.`,
  category_as_note: msg({ message: "Category {detail} imported as a note." }),
  type_as_note: msg({ message: "Type “{detail}” imported as a note." }),
  recycle_bin_to_trash: msg`In the KeePass recycle bin; imported to trash.`,
  attachments_not_exported: msg`Files omitted. Encrypted native export includes attachments.`,
  attachments_not_imported: msg`Attachments not imported.`,
  unrecognized_totp_kept_hidden: msg`Unrecognized TOTP value kept as a hidden field.`,
  totp_settings_ignored: msg`Unreadable TOTP settings ignored.`,
  unknown_custom_field_as_text: msg`Custom field of unknown type imported as text.`,
  ssh_key_not_imported: msg({ message: "SSH key not imported: {detail}." }),
  totp_not_imported: msg({ message: "TOTP not imported: {detail}." }),
  additional_key_not_imported: msg`Additional key in the same item not imported.`,
  attachment_not_imported: msg`Attachment not imported.`,
  item_link_not_imported: msg`Link to another item not imported.`,
  unknown_credential_skipped: msg({ message: "Unknown credential type “{detail}” skipped." }),
  unknown_credential_as_custom_fields: msg({
    message: "Unknown credential type “{detail}” imported as custom fields.",
  }),
  extensions_not_imported: msg`Item extensions (e.g. sharing) not imported.`,
  passkey_unsupported: msg`Passkey skipped: expected a P-256 or Ed25519 key, RP ID and credential ID.`,
  passkey_extensions_not_imported: msg`Passkey extension data (PRF, credBlob, largeBlob) not imported.`,
  url_rules_not_exported: msg`URL match rules are not part of CXF; imported back as domain match.`,
  password_history_not_exported: msg`Password history not exported.`,
  passkey_counter_not_exported: msg({
    message:
      "Passkey for {detail} not exported: CXF allows only passkeys whose signature counter is 0.",
  }),
  totp_exported_as_custom_field: msg({ message: "TOTP exported as a custom field: {detail}." }),
  card_expiry_not_exported: msg`Card expiry not in MM/YYYY form; not exported.`,
  billing_address_not_exported: msg`Billing address link not exported.`,
  custom_fields_exported_as_text: msg`URL, phone and TOTP custom fields exported as text.`,
  ssh_hosts_not_exported: msg`SSH host patterns not exported.`,
  ssh_key_exported_decrypted: msg`SSH key exported decrypted, without its passphrase.`,
  ssh_key_not_exported: msg({ message: "SSH key not exported: {detail}." }),
  no_cxf_type: msg`No CXF type for this item; exported as custom fields.`,
};

/** Translated text; the backend's English `message` for codes this UI does not know. */
export function warningMessage(i18n: I18n, warning: ImportWarning): string {
  const descriptor = Object.hasOwn(MESSAGES, warning.code) ? MESSAGES[warning.code] : undefined;
  if (!descriptor) return warning.message;
  return i18n._({ ...descriptor, values: { detail: warning.detail ?? "" } });
}
