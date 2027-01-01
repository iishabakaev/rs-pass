import { useLingui } from "@lingui/react/macro";
import {
  EllipsisVerticalIcon,
  ExternalLinkIcon,
  KeyRoundIcon,
  StarIcon,
  TimerIcon,
  UserIcon,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import type { ItemSummary } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { openItemUrl, useBatchItems } from "../api/items";
import { type QuickCopyField, quickCopyFields, useQuickCopy } from "../hooks/useQuickCopy";

interface RowMenuProps {
  item: ItemSummary;
  readOnly: boolean;
  /** Controlled so a long press on the row opens it too. */
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

/** Row actions for touch and narrow windows: copies, favorite, open website. */
export function RowMenu({ item, readOnly, open, onOpenChange }: RowMenuProps) {
  const { t } = useLingui();
  const copy = useQuickCopy();
  const batch = useBatchItems();
  const website = item.kind === "login" && item.has_url;
  return (
    <DropdownMenu open={open} onOpenChange={onOpenChange}>
      <DropdownMenuTrigger
        render={
          <Button
            variant="ghost"
            size="icon"
            className="max-md:size-11"
            aria-label={t`Actions for ${item.title}`}
          />
        }
      >
        <EllipsisVerticalIcon />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-56">
        <QuickCopyMenuItems fields={quickCopyFields(item)} onCopy={(field) => copy(item, field)} />
        {!item.trashed && (
          <DropdownMenuItem
            disabled={readOnly}
            onClick={() =>
              batch
                .mutateAsync({ ids: [item.id], op: { set_favorite: !item.favorite } })
                .catch(toastError)
            }
          >
            <StarIcon />
            {item.favorite ? t`Remove from favorites` : t`Add to favorites`}
          </DropdownMenuItem>
        )}
        {website && (
          <DropdownMenuItem onClick={() => openItemUrl(item.id, "website")}>
            <ExternalLinkIcon />
            {t`Open website`}
          </DropdownMenuItem>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function QuickCopyMenuItems({
  fields,
  onCopy,
}: {
  fields: QuickCopyField[];
  onCopy: (field: QuickCopyField) => void;
}) {
  const { t } = useLingui();
  return (
    <>
      {fields.includes("username") && (
        <DropdownMenuItem onClick={() => onCopy("username")}>
          <UserIcon />
          {t`Copy username`}
        </DropdownMenuItem>
      )}
      {fields.includes("password") && (
        <DropdownMenuItem onClick={() => onCopy("password")}>
          <KeyRoundIcon />
          {t`Copy password`}
        </DropdownMenuItem>
      )}
      {fields.includes("code") && (
        <DropdownMenuItem onClick={() => onCopy("code")}>
          <TimerIcon />
          {t`Copy one-time code`}
        </DropdownMenuItem>
      )}
    </>
  );
}
