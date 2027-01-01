import { useState } from "react";
import { useBatchItems } from "../api/items";

/** Tag added in the dialog and the batch that adds or removes a tag; success closes the dialog. */
export function useBulkTag(ids: string[], onDone: () => void) {
  const batch = useBatchItems();
  const [open, setOpen] = useState(false);
  const [tag, setTag] = useState("");
  const run = (op: { add_tag: string } | { remove_tag: string }) =>
    batch.mutate(
      { ids, op },
      {
        onSuccess: () => {
          setOpen(false);
          setTag("");
          onDone();
        },
      },
    );
  return { batch, open, setOpen, tag, setTag, run };
}
