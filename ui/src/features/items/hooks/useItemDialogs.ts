import { useLingui } from "@lingui/react/macro";
import { FolderInputIcon, HistoryIcon } from "lucide-react";
import { useState } from "react";
import type { ItemDetail } from "@/lib/backend";
import { useMoveTargets } from "./useMoveTargets";

export type ItemDialog = "history" | "move";

/** Which of the item's dialogs is open, and the actions that open them: History, and Move to
 * vault when `others` (the move targets) is not empty. */
export function useItemDialogs(item: ItemDetail) {
  const { t } = useLingui();
  const others = useMoveTargets(item);
  const [dialog, setDialog] = useState<ItemDialog | null>(null);
  const history = { icon: HistoryIcon, label: t`History`, open: () => setDialog("history") };
  const move = others.length > 0 && {
    icon: FolderInputIcon,
    label: t`Move to vault`,
    open: () => setDialog("move"),
  };
  return { others, dialog, setDialog, openers: [history, move].filter((a) => a !== false) };
}
