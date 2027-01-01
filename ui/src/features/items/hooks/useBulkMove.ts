import { useState } from "react";
import { useHasVaults, useVaultList, writable } from "@/lib/vaults";
import { useMoveItems } from "../api/items";

/** Move of `ids` to a chosen writable vault; `offered` only with two or more of them. */
export function useBulkMove(ids: string[], onDone: () => void) {
  const targets = useVaultList().filter(writable);
  const many = useHasVaults();
  const move = useMoveItems();
  const [open, setOpen] = useState(false);
  const [target, setTarget] = useState<string>();
  const chosen = target ?? targets[0]?.id;
  const submit = () =>
    chosen &&
    move.mutate(
      { ids, target: chosen },
      {
        onSuccess: () => {
          setOpen(false);
          onDone();
        },
      },
    );
  return {
    offered: many && targets.length >= 2,
    targets,
    move,
    open,
    setOpen,
    chosen,
    setTarget,
    submit,
  };
}
