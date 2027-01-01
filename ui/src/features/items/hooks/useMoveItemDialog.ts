import { useNavigate } from "@tanstack/react-router";
import { useState } from "react";
import type { ItemDetail, VaultSummary } from "@/lib/backend";
import { useMoveItem } from "../api/items";

/** Target vault (first of `others` until one is picked); a done move closes the dialog and
 * opens the copy. */
export function useMoveItemDialog(
  item: ItemDetail,
  others: VaultSummary[],
  onOpenChange: (open: boolean) => void,
) {
  const navigate = useNavigate();
  const move = useMoveItem();
  const [target, setTarget] = useState<string>();
  const chosen = target ?? others[0]?.id;
  const submit = () =>
    chosen &&
    move.mutate(
      { id: item.id, target: chosen },
      {
        onSuccess: (id) => {
          onOpenChange(false);
          void navigate({
            to: "/items/$itemId",
            params: { itemId: id },
            // The copy is in another vault: leave a vault filter.
            search: ({ vault: _, ...rest }) => rest,
          });
        },
      },
    );
  return {
    chosen,
    setTarget,
    shared: others.find((v) => v.id === chosen)?.shared,
    error: move.error,
    pending: move.isPending,
    submit,
  };
}
