import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import type { ImportFormat } from "@/lib/backend";

export const IMPORT_FORMATS: Record<ImportFormat, MessageDescriptor> = {
  bitwarden_json: msg`Bitwarden (JSON)`,
  bitwarden_csv: msg`Bitwarden (CSV)`,
  chrome_csv: msg`Chrome (CSV)`,
  firefox_csv: msg`Firefox (CSV)`,
  apple_csv: msg`Apple Passwords (CSV)`,
  keepass: msg`KeePass (KDBX)`,
  one_password: msg`1Password (1PUX)`,
  rs_pass_csv: msg`rs-pass (CSV)`,
  rs_pass_native: msg`rs-pass encrypted export`,
  cxf: msg`Credential Exchange Format (CXF)`,
};

/** `required`: file is encrypted; `optional`: KeePass may use a key file only. */
export function passwordNeed(format: ImportFormat): "none" | "optional" | "required" {
  if (format === "rs_pass_native") return "required";
  if (format === "keepass") return "optional";
  return "none";
}
