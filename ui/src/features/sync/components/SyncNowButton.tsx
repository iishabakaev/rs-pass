import { useLingui } from "@lingui/react/macro";
import { cn } from "cn";
import { RefreshCwIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { shortcutLabel } from "@/lib/shortcuts";
import { useSyncAllAction } from "../hooks/useSyncAllAction";

/** Header button next to Lock; `side`: where the tooltip opens (rail: right). */
export function SyncNowButton({ side = "bottom" }: { side?: "right" | "bottom" }) {
  const { t } = useLingui();
  const sync = useSyncAllAction();
  const keys = shortcutLabel("CmdOrCtrl+Shift+S");
  const label = t`Sync now (${keys})`;
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Button
            variant="ghost"
            size="icon-lg"
            aria-label={label}
            // Not `disabled`: the tooltip still explains why on hover and focus.
            aria-disabled={!sync.attached}
            aria-busy={sync.pending}
            className={cn(!sync.attached && "opacity-50")}
            onClick={sync.run}
          />
        }
      >
        <RefreshCwIcon className={cn("size-5", sync.pending && "animate-spin")} />
      </TooltipTrigger>
      <TooltipContent side={side}>
        {sync.attached ? label : t`No vault syncs yet. Set it up in Settings → Sync.`}
      </TooltipContent>
    </Tooltip>
  );
}
