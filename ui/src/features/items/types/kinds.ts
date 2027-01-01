import type { MessageDescriptor } from "@lingui/core";
import { msg } from "@lingui/core/macro";
import {
  CreditCardIcon,
  FileKeyIcon,
  IdCardIcon,
  KeyRoundIcon,
  LandmarkIcon,
  type LucideIcon,
  ServerIcon,
  StickyNoteIcon,
  TerminalIcon,
  TimerIcon,
  WalletIcon,
  WifiIcon,
} from "lucide-react";
import type { ItemKind } from "@/lib/backend";

/** `urls`: login websites with a match rule each (`url-rules.ts`). */
type FieldInput = "text" | "multiline" | "list" | "urls" | "url" | "email" | "tel" | "date";

export interface FieldSpec {
  key: string;
  label: MessageDescriptor;
  input?: FieldInput;
  choices?: { value: string; label: MessageDescriptor }[];
  secret?: boolean;
  mono?: boolean;
  /** Offer the password generator. */
  generate?: boolean;
}

interface KindSpec {
  label: MessageDescriptor;
  plural: MessageDescriptor;
  icon: LucideIcon;
  fields: FieldSpec[];
  /** Secret field holding the TOTP seed; shows a live code. */
  totpField?: string;
}

const secret = (key: string, label: MessageDescriptor, extra?: Partial<FieldSpec>): FieldSpec => ({
  key,
  label,
  secret: true,
  mono: true,
  ...extra,
});

/**
 * Every item kind, per docs/product/item-types.md. Field keys and `secret` mirror the model
 * (`ItemType::field_keys`), checked by a desktop test.
 */
export const KINDS: Record<ItemKind, KindSpec> = {
  login: {
    label: msg`Login`,
    plural: msg`Logins`,
    icon: KeyRoundIcon,
    totpField: "totp",
    fields: [
      { key: "username", label: msg`Username` },
      secret("password", msg`Password`, { generate: true }),
      { key: "urls", label: msg`Websites`, input: "urls" },
      secret("totp", msg`One-time password secret`),
    ],
  },
  note: { label: msg`Secure note`, plural: msg`Secure notes`, icon: StickyNoteIcon, fields: [] },
  card: {
    label: msg`Card`,
    plural: msg`Cards`,
    icon: CreditCardIcon,
    fields: [
      { key: "holder", label: msg`Cardholder` },
      secret("number", msg`Number`),
      { key: "brand", label: msg`Brand` },
      { key: "expiry", label: msg`Expiry (MM/YYYY)` },
      secret("cvv", msg`Security code`),
      secret("pin", msg`PIN`),
    ],
  },
  identity: {
    // Context: the age key field below is also "Identity" but needs a different translation.
    label: msg({ message: "Identity", context: "item kind" }),
    plural: msg`Identities`,
    icon: IdCardIcon,
    fields: [
      { key: "first_name", label: msg`First name` },
      { key: "middle_name", label: msg`Middle name` },
      { key: "last_name", label: msg`Last name` },
      { key: "email", label: msg`Email`, input: "email" },
      { key: "phone", label: msg`Phone`, input: "tel" },
      { key: "company", label: msg`Company` },
      { key: "birth_date", label: msg`Birth date`, input: "date" },
      { key: "street", label: msg`Street` },
      { key: "city", label: msg`City` },
      { key: "region", label: msg`Region` },
      { key: "postal_code", label: msg`Postal code` },
      { key: "country", label: msg`Country` },
    ],
  },
  totp: {
    label: msg`One-time password`,
    plural: msg`One-time codes`,
    icon: TimerIcon,
    totpField: "uri",
    fields: [
      { key: "issuer", label: msg`Issuer` },
      { key: "account", label: msg`Account` },
      secret("uri", msg`Setup key or otpauth URI`),
    ],
  },
  ssh_key: {
    label: msg`SSH key`,
    plural: msg`SSH keys`,
    icon: TerminalIcon,
    fields: [
      { key: "algorithm", label: msg`Algorithm` },
      { key: "public_key", label: msg`Public key`, input: "multiline", mono: true },
      { key: "fingerprint", label: msg`Fingerprint`, mono: true },
      secret("private_key", msg`Private key`, { input: "multiline" }),
      secret("passphrase", msg`Passphrase`, { generate: true }),
      { key: "hosts", label: msg`Hosts`, input: "list" },
    ],
  },
  age_key: {
    label: msg`age key`,
    plural: msg`age keys`,
    icon: FileKeyIcon,
    fields: [
      { key: "recipient", label: msg`Recipient`, mono: true },
      secret("identity", msg`Identity`),
    ],
  },
  bank_account: {
    label: msg`Bank account`,
    plural: msg`Bank accounts`,
    icon: LandmarkIcon,
    fields: [
      { key: "holder", label: msg`Account holder` },
      secret("iban", msg`IBAN`),
      secret("account", msg`Account number`),
      { key: "bic", label: msg`BIC` },
      { key: "routing", label: msg`Routing number` },
      secret("pin", msg`PIN`),
    ],
  },
  software_license: {
    label: msg`Software license`,
    plural: msg`Software licenses`,
    icon: FileKeyIcon,
    fields: [
      { key: "product", label: msg`Product` },
      secret("key", msg`License key`),
      { key: "licensee", label: msg`Licensee` },
      { key: "version", label: msg`Version` },
      { key: "purchased", label: msg`Purchase date`, input: "date" },
    ],
  },
  api_credential: {
    label: msg`API credential`,
    plural: msg`API credentials`,
    icon: ServerIcon,
    fields: [
      secret("key", msg`API key`),
      secret("secret", msg`API secret`),
      { key: "host", label: msg`Host` },
      { key: "expires", label: msg`Expiry date`, input: "date" },
    ],
  },
  id_document: {
    label: msg`Identity document`,
    plural: msg`Identity documents`,
    icon: IdCardIcon,
    fields: [
      { key: "kind", label: msg`Document type` },
      secret("number", msg`Document number`),
      { key: "issuer", label: msg`Issuing authority` },
      { key: "issued", label: msg`Issue date`, input: "date" },
      { key: "expires", label: msg`Expiry date`, input: "date" },
    ],
  },
  wifi: {
    label: msg`Wi-Fi network`,
    plural: msg`Wi-Fi networks`,
    icon: WifiIcon,
    fields: [
      { key: "ssid", label: msg`Network name (SSID)` },
      secret("password", msg`Password`),
      {
        key: "security",
        label: msg`Network security`,
        choices: [
          { value: "wpa2-personal", label: msg`WPA2 Personal` },
          { value: "wpa3-personal", label: msg`WPA3 Personal` },
          { value: "wpa-personal", label: msg`WPA Personal` },
          { value: "wep", label: msg`WEP` },
          { value: "unsecured", label: msg`Open network` },
        ],
      },
      {
        key: "hidden",
        label: msg`Hidden network`,
        choices: [
          { value: "false", label: msg`No` },
          { value: "true", label: msg`Yes` },
        ],
      },
    ],
  },
  crypto_wallet: {
    label: msg`Crypto wallet`,
    plural: msg`Crypto wallets`,
    icon: WalletIcon,
    fields: [
      secret("seed_phrase", msg`Recovery phrase`, { input: "multiline" }),
      { key: "address", label: msg`Wallet address` },
      secret("password", msg`Password`),
    ],
  },
  openbao_credential: {
    label: msg`OpenBao credential`,
    plural: msg`OpenBao credentials`,
    icon: ServerIcon,
    fields: [
      { key: "address", label: msg`Address`, input: "url" },
      { key: "namespace", label: msg`Namespace` },
      secret("token", msg`Token`),
      { key: "role_id", label: msg`Role ID`, mono: true },
      secret("secret_id", msg`Secret ID`),
      secret("unseal_share", msg`Unseal key share`),
      secret("recovery_share", msg`Recovery key share`),
    ],
  },
};
