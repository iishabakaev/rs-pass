import { useLingui } from "@lingui/react/macro";
import { KINDS } from "@/features/items/types/kinds";
import { type QuickDetail, TOTP_CODE_FIELD, USERNAME_FIELD } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";

export interface QuickDetailRow {
  key: string;
  label: string;
  /** `null`: a secret, shown as dots. */
  value: string | null;
  mono?: boolean;
  copy?: () => void;
}

/**
 * The item's fields in the order of its kind: index-tier values as text, secrets that hold a
 * value as dots (a card number: its last four digits). Copies go through Rust; a one-time
 * password copies its current code, never the seed.
 */
export function useQuickDetailRows(detail: QuickDetail): QuickDetailRow[] {
  const { t, i18n } = useLingui();
  const { copyField, copyValue } = useClipboard();
  const kind = KINDS[detail.kind];
  return kind.fields.flatMap((spec): QuickDetailRow[] => {
    const value = detail.fields[spec.key];
    const label = i18n._(spec.label);
    const copy = (field: string) => () => void copyField(detail.id, field);
    if (spec.key === kind.totpField) {
      if (!detail.secrets.includes(spec.key)) return [];
      return [{ key: spec.key, label: t`One-time code`, value: null, copy: copy(TOTP_CODE_FIELD) }];
    }
    if (spec.secret) {
      if (!detail.secrets.includes(spec.key)) return [];
      const shown = typeof value === "string" ? value : null;
      return [{ key: spec.key, label, value: shown, mono: true, copy: copy(spec.key) }];
    }
    if (value === undefined) return [];
    if (Array.isArray(value)) return [{ key: spec.key, label, value: value.join("\n") }];
    const copyText = spec.key === USERNAME_FIELD ? copy(USERNAME_FIELD) : () => copyValue(value);
    return [{ key: spec.key, label, value, mono: spec.mono, copy: copyText }];
  });
}
