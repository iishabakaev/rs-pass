import { useLingui } from "@lingui/react/macro";
import { KeyRoundIcon, TimerIcon, UserIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import type { ItemSummary } from "@/lib/backend";
import { shortcutLabel } from "@/lib/shortcuts";
import { type QuickCopyField, quickCopyFields, useQuickCopy } from "../hooks/useQuickCopy";

const ICONS = { username: UserIcon, password: KeyRoundIcon, code: TimerIcon };

/** Wide windows: copy buttons shown while the row is hovered or has focus. */
export function RowQuickCopy({ item }: { item: ItemSummary }) {
  const { t } = useLingui();
  const copy = useQuickCopy();
  const title = item.title;
  const labels: Record<QuickCopyField, string> = {
    username: t`Copy username of ${title}`,
    password: t`Copy password of ${title}`,
    code: t`Copy one-time code of ${title}`,
  };
  const keys: Record<QuickCopyField, string> = {
    username: shortcutLabel("CmdOrCtrl+C"),
    password: shortcutLabel("CmdOrCtrl+Shift+C"),
    code: shortcutLabel("CmdOrCtrl+Alt+C"),
  };
  const fields = quickCopyFields(item);
  if (fields.length === 0) return null;
  return (
    <span className="hidden items-center opacity-0 group-focus-within:opacity-100 group-hover:opacity-100 md:flex">
      {fields.map((field) => {
        const Icon = ICONS[field];
        return (
          <Tooltip key={field}>
            <TooltipTrigger
              render={
                <Button
                  variant="ghost"
                  size="icon-sm"
                  // Keyboard: the row shortcuts or the row menu instead, so Tab stays short.
                  tabIndex={-1}
                  aria-label={labels[field]}
                  onClick={() => copy(item, field)}
                />
              }
            >
              <Icon />
            </TooltipTrigger>
            <TooltipContent>
              {labels[field]} ({keys[field]})
            </TooltipContent>
          </Tooltip>
        );
      })}
    </span>
  );
}
