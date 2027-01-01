import { t } from "@lingui/core/macro";
import { z } from "zod";
import {
  CUSTOM_FIELD_KINDS,
  type CustomFieldInput,
  type FieldValue,
  type ItemDetail,
  type ItemInput,
  type ItemKind,
} from "@/lib/backend";
import { readUrlRows } from "@/lib/url-rules";
import { KINDS } from "./kinds";

const SECRET_CUSTOM = new Set(["hidden", "totp"]);
export const isSecretCustom = (kind: string) => SECRET_CUSTOM.has(kind);

export const itemFormSchema = z.object({
  title: z
    .string()
    .trim()
    .min(1, { error: () => t`Title is required.` }),
  tags: z.string(),
  favorite: z.boolean(),
  /** Logins: kept out of suggestions while locked (phones). */
  hideWhileLocked: z.boolean(),
  notes: z.string(),
  fields: z.record(z.string(), z.string()),
  secrets: z.record(z.string(), z.string()),
  custom: z.array(
    z.object({
      id: z.string().optional(),
      label: z
        .string()
        .trim()
        .min(1, { error: () => t`Label is required.` }),
      kind: z.enum(CUSTOM_FIELD_KINDS),
      section: z.string(),
      value: z.string(),
      /** Stored secret not sent to UI; empty `value` keeps it. */
      masked: z.boolean(),
    }),
  ),
});

export type ItemFormValues = z.infer<typeof itemFormSchema>;
type CustomFormValue = ItemFormValues["custom"][number];

export function emptyFormValues(): ItemFormValues {
  return {
    title: "",
    tags: "",
    favorite: false,
    hideWhileLocked: false,
    notes: "",
    fields: {},
    secrets: {},
    custom: [],
  };
}

export function detailToFormValues(detail: ItemDetail): ItemFormValues {
  const fields = Object.fromEntries(
    Object.entries(detail.fields).map(([k, v]) => [k, Array.isArray(v) ? v.join("\n") : v]),
  );
  return {
    title: detail.title,
    tags: detail.tags.join(", "),
    favorite: detail.favorite,
    hideWhileLocked: detail.hide_while_locked,
    notes: detail.notes,
    fields,
    secrets: {},
    custom: detail.custom.map((c) => ({
      id: c.id,
      label: c.label,
      kind: c.kind,
      section: c.section ?? "",
      value: c.value ?? "",
      masked: c.value === null,
    })),
  };
}

const splitList = (value: string) =>
  value
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);

function toCustomInput(c: CustomFormValue): CustomFieldInput {
  const keep = c.masked && isSecretCustom(c.kind) && c.value === "";
  return {
    id: c.id,
    label: c.label.trim(),
    kind: c.kind,
    section: c.section.trim() || null,
    ...(keep ? {} : { value: c.value }),
  };
}

export function formValuesToInput(kind: ItemKind, values: ItemFormValues): ItemInput {
  const fields: Record<string, FieldValue> = {};
  for (const spec of KINDS[kind].fields) {
    if (spec.input === "urls") {
      // First = primary; a row without a rule gets the vault's default.
      const rows = readUrlRows(values.fields[spec.key], values.fields.url_rules)
        .map((r) => ({ url: r.url.trim(), rule: r.rule }))
        .filter((r) => r.url);
      if (rows.length === 0) continue;
      fields[spec.key] = rows.map((r) => r.url);
      fields.url_rules = rows.map((r) => r.rule);
      continue;
    }
    const text = values.fields[spec.key];
    const raw = spec.key === "ssid" ? text : text?.trim();
    if (spec.secret || !raw) continue;
    fields[spec.key] = spec.input === "list" ? splitList(raw) : raw;
  }
  const secrets = Object.fromEntries(Object.entries(values.secrets).filter(([, v]) => v !== ""));
  return {
    kind,
    title: values.title.trim(),
    tags: splitList(values.tags),
    favorite: values.favorite,
    notes: values.notes,
    fields,
    secrets,
    custom: values.custom.map(toCustomInput),
    ...(kind === "login" ? { hide_while_locked: values.hideWhileLocked } : {}),
  };
}

/** Input that keeps every stored secret; for metadata-only updates like favorite. */
export function detailToInput(detail: ItemDetail, patch?: Partial<ItemFormValues>): ItemInput {
  return formValuesToInput(detail.kind, { ...detailToFormValues(detail), ...patch });
}
