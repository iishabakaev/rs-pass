import { useLingui } from "@lingui/react/macro";
import { withForm } from "@/components/form/app-form";
import type { ItemKind } from "@/lib/backend";
import type { GeneratorSlot } from "../types/generator-slot";
import { emptyFormValues } from "../types/item-form";
import { type FieldSpec, KINDS } from "../types/kinds";
import { ScanQrButton } from "./ScanQrButton";
import { StoredSecretHint } from "./StoredSecretHint";
import { UrlListField } from "./UrlListField";

// No `date`: WebKit shows today's date in an empty date input, which reads as a stored value.
const INPUT_TYPE: Partial<Record<NonNullable<FieldSpec["input"]>, string>> = {
  url: "url",
  email: "email",
  tel: "tel",
};

export const KindFields = withForm({
  defaultValues: emptyFormValues(),
  props: {
    kind: "login" as ItemKind,
    itemId: null as string | null,
    storedSecrets: [] as string[],
    renderGenerator: undefined as GeneratorSlot | undefined,
  },
  render: function Render({ form, kind, itemId, storedSecrets, renderGenerator }) {
    const { i18n } = useLingui();
    return KINDS[kind].fields.map((spec) => {
      const label = i18n._(spec.label);
      if (spec.input === "urls") {
        return <UrlsKindField key={spec.key} form={form} spec={spec} label={label} />;
      }
      if (spec.secret) {
        return (
          <SecretKindField
            key={spec.key}
            form={form}
            kind={kind}
            spec={spec}
            label={label}
            storedIn={storedSecrets.includes(spec.key) ? itemId : null}
            renderGenerator={renderGenerator}
          />
        );
      }
      return <PlainKindField key={spec.key} form={form} spec={spec} label={label} />;
    });
  },
});

const UrlsKindField = withForm({
  defaultValues: emptyFormValues(),
  props: {
    spec: {} as FieldSpec,
    label: "",
  },
  render: function Render({ form, spec, label }) {
    return (
      <form.Subscribe
        selector={(s) => [s.values.fields[spec.key], s.values.fields.url_rules] as const}
      >
        {([urls, rules]) => (
          <UrlListField
            label={label}
            urls={urls}
            rules={rules}
            onChange={(next) => {
              form.setFieldValue(`fields.${spec.key}`, next.urls);
              form.setFieldValue("fields.url_rules", next.url_rules);
            }}
          />
        )}
      </form.Subscribe>
    );
  },
});

const SecretKindField = withForm({
  defaultValues: emptyFormValues(),
  props: {
    kind: "login" as ItemKind,
    spec: {} as FieldSpec,
    label: "",
    /** Item holding a stored value for this field. */
    storedIn: null as string | null,
    renderGenerator: undefined as GeneratorSlot | undefined,
  },
  render: function Render({ form, kind, spec, label, storedIn, renderGenerator }) {
    const { t } = useLingui();
    const name = `secrets.${spec.key}` as const;
    return (
      <form.AppField name={name}>
        {(field) => (
          <field.PasswordField
            label={label}
            multiline={spec.input === "multiline"}
            placeholder={storedIn ? t`Unchanged` : undefined}
            description={storedIn && <StoredSecretHint itemId={storedIn} field={spec.key} />}
            addon={
              spec.key === KINDS[kind].totpField ? (
                <ScanQrButton onValue={(uri) => form.setFieldValue(name, uri)} />
              ) : (
                spec.generate && renderGenerator?.((value) => form.setFieldValue(name, value))
              )
            }
          />
        )}
      </form.AppField>
    );
  },
});

const PlainKindField = withForm({
  defaultValues: emptyFormValues(),
  props: {
    spec: {} as FieldSpec,
    label: "",
  },
  render: function Render({ form, spec, label }) {
    const { t, i18n } = useLingui();
    const options = spec.choices?.map(({ value, label }) => ({ value, label: i18n._(label) }));
    return (
      <form.AppField name={`fields.${spec.key}`}>
        {(field) => {
          if (options) {
            const current = field.state.value;
            const choices =
              current && !options.some((o) => o.value === current)
                ? [...options, { value: current, label: current }]
                : options;
            return (
              <field.SelectField
                label={label}
                options={[{ value: "", label: t`Unspecified` }, ...choices]}
              />
            );
          }
          return spec.input === "multiline" || spec.input === "list" ? (
            <field.TextareaField
              label={label}
              rows={spec.input === "list" ? 2 : 3}
              className={spec.mono ? "font-mono" : undefined}
              description={spec.input === "list" ? t`One per line.` : undefined}
            />
          ) : (
            <field.TextField
              label={label}
              type={(spec.input && INPUT_TYPE[spec.input]) || "text"}
              className={spec.mono ? "font-mono" : undefined}
              placeholder={spec.input === "date" ? t`YYYY-MM-DD` : undefined}
            />
          );
        }}
      </form.AppField>
    );
  },
});
