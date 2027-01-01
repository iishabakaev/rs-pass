import { useLingui } from "@lingui/react/macro";
import { Button } from "@/components/ui/button";
import type { FieldRef } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useReveal } from "../hooks/useReveal";

/** Form hint for a stored secret left out of the form; shows the current value on demand, never in form state. */
export function StoredSecretHint({ itemId, field }: { itemId: string; field: FieldRef }) {
  const { t } = useLingui();
  const { value, toggle } = useReveal(itemId, field);
  return (
    <>
      <span className="flex flex-wrap items-center gap-x-2">
        {t`Leave empty to keep the current value.`}
        <Button
          type="button"
          variant="link"
          size="sm"
          className="px-0"
          aria-pressed={value !== null}
          onClick={() => toggle().catch(toastError)}
        >
          {value === null ? t`Show current value` : t`Hide current value`}
        </Button>
      </span>
      {value !== null && (
        <span className="block font-mono break-all whitespace-pre-wrap text-foreground">
          {value}
        </span>
      )}
    </>
  );
}
