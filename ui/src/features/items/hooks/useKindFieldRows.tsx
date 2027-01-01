import { useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { type ItemDetail, USERNAME_FIELD } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { FieldRow } from "../components/FieldRow";
import { SecretFieldRow } from "../components/SecretFieldRow";
import { UrlList } from "../components/UrlList";
import { KINDS } from "../types/kinds";

/** Detail rows of the item kind's own fields; empty fields and missing secrets are skipped. */
export function useKindFieldRows(
  item: ItemDetail,
  renderTotp?: (item: ItemDetail, editable: boolean) => ReactNode,
  editable = false,
): ReactNode[] {
  const { t, i18n } = useLingui();
  const { copyField, copyValue } = useClipboard();
  const spec = KINDS[item.kind];
  return spec.fields.flatMap((f) => {
    const label = i18n._(f.label);
    if (f.secret) {
      if (!item.secrets.includes(f.key)) return [];
      if (f.key === spec.totpField && renderTotp) {
        return [
          <FieldRow key={f.key} label={t`One-time password`}>
            {renderTotp(item, editable)}
          </FieldRow>,
        ];
      }
      return [<SecretFieldRow key={f.key} itemId={item.id} field={f.key} label={label} />];
    }
    const value = item.fields[f.key];
    const text = Array.isArray(value) ? value.join("\n") : value;
    if (!text) return [];
    if (f.input === "urls" && Array.isArray(value)) {
      const rules = item.fields.url_rules;
      return [
        <FieldRow key={f.key} label={label} mono={f.mono} onCopy={() => copyValue(text)}>
          <UrlList itemId={item.id} urls={value} rules={Array.isArray(rules) ? rules : []} />
        </FieldRow>,
      ];
    }
    // A login username goes through Rust like the list's quick copy (counts as a use).
    const copy =
      item.kind === "login" && f.key === USERNAME_FIELD
        ? () => copyField(item.id, USERNAME_FIELD)
        : () => copyValue(text);
    return [
      <FieldRow key={f.key} label={label} mono={f.mono} onCopy={copy}>
        {text}
      </FieldRow>,
    ];
  });
}
