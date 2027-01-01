import { Trans, useLingui } from "@lingui/react/macro";
import { PlusIcon, XIcon } from "lucide-react";
import { withForm } from "@/components/form/app-form";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import { FieldLegend, FieldSet } from "@/components/ui/field";
import { CUSTOM_FIELD_KINDS, customFieldRef } from "@/lib/backend";
import { CUSTOM_KIND_LABELS } from "../types/custom-kinds";
import { emptyFormValues, type ItemFormValues, isSecretCustom } from "../types/item-form";
import { StoredSecretHint } from "./StoredSecretHint";

type CustomRow = ItemFormValues["custom"][number];

const newCustomField = (): CustomRow => ({
  id: crypto.randomUUID(),
  label: "",
  kind: "text",
  section: "",
  value: "",
  masked: false,
});

export const CustomFieldsEditor = withForm({
  defaultValues: emptyFormValues(),
  props: {
    itemId: null as string | null,
  },
  render: function Render({ form, itemId }) {
    const { i18n } = useLingui();
    const kindOptions = CUSTOM_FIELD_KINDS.map((k) => ({
      value: k,
      label: i18n._(CUSTOM_KIND_LABELS[k]),
    }));

    return (
      <form.AppField name="custom" mode="array">
        {(list) => (
          <FieldSet>
            <FieldLegend variant="label">
              <Trans>Custom fields</Trans>
            </FieldLegend>
            {list.state.value.map((row, i) => (
              <CustomFieldRow
                key={row.id}
                form={form}
                index={i}
                row={row}
                itemId={itemId}
                kindOptions={kindOptions}
                onRemove={() => list.removeValue(i)}
              />
            ))}
            <Button
              type="button"
              variant="outline"
              className="self-start"
              onClick={() => list.pushValue(newCustomField())}
            >
              <PlusIcon />
              <Trans>Add field</Trans>
            </Button>
          </FieldSet>
        )}
      </form.AppField>
    );
  },
});

const CustomFieldRow = withForm({
  defaultValues: emptyFormValues(),
  props: {
    index: 0,
    row: {} as CustomRow,
    itemId: null as string | null,
    kindOptions: [] as { value: string; label: string }[],
    onRemove: () => {},
  },
  render: function Render({ form, index: i, row, itemId, kindOptions, onRemove }) {
    const { t } = useLingui();
    return (
      <div className="grid grid-cols-[1fr_9rem_auto] items-end gap-2 rounded-lg border p-3">
        <form.AppField name={`custom[${i}].label`}>
          {(field) => <field.TextField label={t`Label`} />}
        </form.AppField>
        <form.AppField name={`custom[${i}].kind`}>
          {(field) => <field.SelectField label={t`Type`} options={kindOptions} />}
        </form.AppField>
        <IconButton
          type="button"
          variant="ghost"
          size="icon"
          label={t`Remove field`}
          onClick={onRemove}
        >
          <XIcon />
        </IconButton>
        <div className="col-span-3 grid grid-cols-[1fr_9rem] gap-2">
          <form.AppField name={`custom[${i}].value`}>
            {(field) =>
              isSecretCustom(row.kind) ? (
                <field.PasswordField
                  label={t`Value`}
                  placeholder={row.masked ? t`Unchanged` : undefined}
                  description={
                    row.masked &&
                    itemId &&
                    row.id && <StoredSecretHint itemId={itemId} field={customFieldRef(row.id)} />
                  }
                />
              ) : (
                <field.TextField label={t`Value`} />
              )
            }
          </form.AppField>
          <form.AppField name={`custom[${i}].section`}>
            {(field) => <field.TextField label={t`Section`} />}
          </form.AppField>
        </div>
      </div>
    );
  },
});
