import { Trans } from "@lingui/react/macro";
import { cn } from "cn";
import { withForm } from "@/components/form/app-form";
import { Button } from "@/components/ui/button";
import { emptyFormValues } from "../types/item-form";
import type { NavBarSlot } from "../types/nav-bar-slot";

/** Cancel and Save: a sticky bar under the fields; on phones in the top bar (Cancel at the start). */
export const ItemFormActions = withForm({
  defaultValues: emptyFormValues(),
  props: {
    pending: false,
    navBar: undefined as NavBarSlot | undefined,
    onCancel: () => {},
  },
  render: function Render({ form, pending, navBar, onCancel }) {
    // The phone toolbar lives outside the form, so handle its click directly.
    const save = (inBar: boolean) => (
      <form.AppForm>
        <form.SubmitButton
          type={inBar ? "button" : "submit"}
          onClick={inBar ? () => void form.handleSubmit() : undefined}
          disabled={pending}
          variant={inBar ? "ghost" : "default"}
          className={cn(inBar && "font-semibold")}
        >
          <Trans>Save</Trans>
        </form.SubmitButton>
      </form.AppForm>
    );
    return (
      <>
        {navBar?.({
          start: (
            <Button type="button" variant="ghost" onClick={onCancel}>
              <Trans>Cancel</Trans>
            </Button>
          ),
          end: save(true),
        })}
        {/* Sticks to the bottom of the scrolling pane: Save stays in view on long forms. Spans
            the editor's `Page` gutter (p-4 md:p-6). */}
        <div
          className={cn(
            "sticky bottom-0 -mx-4 flex justify-end gap-2 border-t bg-background/95 px-4 py-3 md:-mx-6 md:px-6 backdrop-blur supports-backdrop-filter:bg-background/80",
            navBar && "max-md:hidden",
          )}
        >
          <Button type="button" variant="outline" onClick={onCancel}>
            <Trans>Cancel</Trans>
          </Button>
          {save(false)}
        </div>
      </>
    );
  },
});
