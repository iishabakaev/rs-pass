import { useLingui } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { backend, type FieldRef } from "./backend";
import { toastError } from "./backend-errors";
import { markUsed } from "./last-used";

/** Own text for an expected failure (e.g. a field the item lacks); `null` = default toast. */
type Describe = (error: unknown) => string | null;

/** Copy via Rust: it writes the clipboard and clears it after the configured delay. */
export function useClipboard() {
  const { t } = useLingui();
  const client = useQueryClient();

  const notify = (promise: Promise<unknown>, describe?: Describe) =>
    promise.then(
      () => toast.success(t`Copied`, { description: t`Clipboard clears automatically.` }),
      (error: unknown) => {
        const text = describe?.(error);
        if (text) toast.info(text);
        else toastError(error);
      },
    );

  return {
    copyField: (id: string, field: FieldRef, describe?: Describe) =>
      notify(
        backend.itemCopy(id, field).then(() => markUsed(client, id)),
        describe,
      ),
    copyValue: (value: string) => notify(backend.clipboardCopy(value)),
  };
}
