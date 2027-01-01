import { Trans, useLingui } from "@lingui/react/macro";
import { withForm } from "@/components/form/app-form";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { ItemKind } from "@/lib/backend";
import { emptyFormValues } from "../types/item-form";

/** Notes, tags, favorite and (logins) hide-while-locked. */
export const ItemMetaFields = withForm({
  defaultValues: emptyFormValues(),
  props: {
    kind: "login" as ItemKind,
  },
  render: function Render({ form, kind }) {
    const { t } = useLingui();
    return (
      <>
        <form.AppField name="notes">
          {(field) => (
            <field.TextareaField
              label={kind === "note" ? t`Note` : t`Notes`}
              rows={kind === "note" ? 12 : 3}
            />
          )}
        </form.AppField>
        <form.AppField name="tags">
          {(field) => <field.TextField label={t`Tags`} description={t`Separate with commas.`} />}
        </form.AppField>
        <form.Field name="favorite">
          {(field) => (
            <Label className="flex items-center gap-2 font-normal">
              <Switch checked={field.state.value} onCheckedChange={field.handleChange} />
              <Trans>Favorite</Trans>
            </Label>
          )}
        </form.Field>
        {kind === "login" && (
          <form.Field name="hideWhileLocked">
            {(field) => (
              <div className="flex flex-col gap-1">
                <Label className="flex items-center gap-2 font-normal">
                  <Switch checked={field.state.value} onCheckedChange={field.handleChange} />
                  <Trans>Hide while locked</Trans>
                </Label>
                <p className="text-xs text-muted-foreground">
                  <Trans>
                    Not suggested by phone autofill or the browser extension before you unlock, even
                    where locked suggestions are on.
                  </Trans>
                </p>
              </div>
            )}
          </form.Field>
        )}
      </>
    );
  },
});
