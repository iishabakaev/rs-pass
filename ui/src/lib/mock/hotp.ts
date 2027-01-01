import { BackendError, type CustomHotpSource } from "../backend";
import type { StoredCustom, StoredItem } from "./state";
import { parseTotp } from "./totp";

export const MAX_COUNTER = 18_446_744_073_709_551_615n;
const KEYS = new Set(["secret", "counter", "algorithm", "digits", "issuer"]);

/** Browser preview grammar for HOTP fields. */
export function parseHotp(source: string) {
  const control = [...source].some((char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127);
  if (!source.startsWith("otpauth://hotp/") || /[\s#]/.test(source) || control) {
    throw new BackendError("invalid_input");
  }
  const url = new URL(source);
  const query = source.split("?")[1] ?? "";
  const raw = new Map<string, string>();
  for (const pair of query.split("&")) {
    const [key = "", ...value] = pair.split("=");
    if (!KEYS.has(key) || raw.has(key)) throw new BackendError("invalid_input");
    raw.set(key, value.join("="));
  }
  const counter = raw.get("counter") ?? "";
  const algorithm = raw.get("algorithm");
  const digits = raw.get("digits");
  if (
    url.pathname === "/" ||
    !url.searchParams.get("secret") ||
    !/^[0-9]+$/.test(counter) ||
    BigInt(counter) > MAX_COUNTER ||
    (algorithm !== undefined && algorithm !== "SHA1") ||
    (digits !== undefined && !/^[678]$/.test(digits)) ||
    decodeURIComponent(url.pathname).startsWith("/Steam:") ||
    url.searchParams.get("issuer") === "Steam"
  ) {
    throw new BackendError("invalid_input");
  }
  url.hostname = "totp";
  url.searchParams.delete("counter");
  return { params: parseTotp(url.toString()), counter: BigInt(counter) };
}

export function hasHotp(item: StoredItem): boolean {
  const source = item.kind === "totp" ? item.secrets.uri : item.secrets.totp;
  if (!source) return false;
  try {
    parseHotp(source);
    return true;
  } catch {
    return false;
  }
}

/** Preview custom fields have legacy position IDs; consumption uses the exact label. */
export function customHotpSource(item: StoredItem, field: StoredCustom): CustomHotpSource | null {
  if (
    field.kind !== "totp" ||
    !field.label ||
    item.custom.filter((other) => other.label === field.label).length !== 1
  )
    return null;
  try {
    parseHotp(field.value);
    return { label: field.label };
  } catch {
    return null;
  }
}

export function hotpAvailability(item: StoredItem, current: boolean) {
  const uri = item.kind === "totp" ? item.secrets.uri : item.secrets.totp;
  const primary = current && hasHotp(item) && parseHotp(uri ?? "").counter < MAX_COUNTER;
  const custom = current
    ? item.custom.flatMap((field) => {
        const source = customHotpSource(item, field);
        return source && parseHotp(field.value).counter < MAX_COUNTER ? [source] : [];
      })
    : [];
  return { primary, custom };
}
