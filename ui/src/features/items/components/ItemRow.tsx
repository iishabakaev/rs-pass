import { useLingui } from "@lingui/react/macro";
import { Link } from "@tanstack/react-router";
import { cn } from "cn";
import { StarIcon } from "lucide-react";
import { type MouseEvent, memo, useState } from "react";
import { Checkbox } from "@/components/ui/checkbox";
import { VaultBadge } from "@/components/VaultBadge";
import type { ItemSummary } from "@/lib/backend";
import { useLongPress } from "../hooks/useLongPress";
import { ItemIcon } from "./ItemIcon";
import { RowMenu } from "./RowMenu";
import { RowQuickCopy } from "./RowQuickCopy";

interface ItemRowProps {
  item: ItemSummary;
  /** All-vaults view; the badge appears only when the account has several vaults. */
  showVault: boolean;
  readOnly: boolean;
  /** Checkboxes shown (selection mode or a selection exists). */
  selecting: boolean;
  checked: boolean;
  onToggle: (id: string) => void;
  /** `true` when the click changed the selection instead of opening the item. */
  onRowClick: (id: string, e: MouseEvent) => boolean;
  /** Compact density; phones keep 44 pt rows. */
  compact: boolean;
}

/** One list row: the item link, then (siblings, not inside the link) its actions. Memoized:
 * a selection change re-renders only the rows whose `checked` changed. */
export const ItemRow = memo(function ItemRow({
  item,
  showVault,
  readOnly,
  selecting,
  checked,
  onToggle,
  onRowClick,
  compact,
}: ItemRowProps) {
  const { t } = useLingui();
  const [menuOpen, setMenuOpen] = useState(false);
  const press = useLongPress(() => setMenuOpen(true));
  return (
    <div
      className={cn(
        // Open item: accent plus a brand bar at the start; hover only a lighter tint.
        "group flex items-center gap-1 rounded-md pr-1 hover:bg-muted/60 has-[[data-status=active]]:bg-accent has-[[data-status=active]]:shadow-[inset_2px_0_0_var(--brand)]",
        checked && "bg-accent/60",
      )}
    >
      {selecting && (
        <span className="flex size-11 shrink-0 items-center justify-center md:size-8">
          <Checkbox
            checked={checked}
            onCheckedChange={() => onToggle(item.id)}
            aria-label={t`Select ${item.title}`}
          />
        </span>
      )}
      <RowLink
        item={item}
        showVault={showVault}
        compact={compact}
        press={press}
        onRowClick={onRowClick}
      />
      {!selecting && (
        <>
          <RowQuickCopy item={item} />
          <RowMenu item={item} readOnly={readOnly} open={menuOpen} onOpenChange={setMenuOpen} />
        </>
      )}
    </div>
  );
});

interface RowLinkProps {
  item: ItemSummary;
  showVault: boolean;
  compact: boolean;
  press: ReturnType<typeof useLongPress>;
  onRowClick: ItemRowProps["onRowClick"];
}

function RowLink({
  item,
  showVault,
  compact,
  press: { swallowClick, ...press },
  onRowClick,
}: RowLinkProps) {
  return (
    <Link
      to="/items/$itemId"
      params={{ itemId: item.id }}
      search={(prev) => prev}
      data-item-link
      data-item-id={item.id}
      onClick={(e) => {
        if (!swallowClick(e)) onRowClick(item.id, e);
      }}
      {...press}
      className={cn(
        "flex min-w-0 flex-1 touch-manipulation items-center gap-3 rounded-md px-3 py-2 outline-none select-none [-webkit-touch-callout:none] focus-visible:ring-2 focus-visible:ring-ring max-md:min-h-11",
        compact && "md:gap-2 md:py-1",
      )}
    >
      <span
        className={cn(
          "flex size-8 shrink-0 items-center justify-center rounded-md bg-muted text-muted-foreground",
          compact && "md:size-6",
        )}
      >
        <ItemIcon id={item.id} kind={item.kind} />
      </span>
      <RowTitle item={item} compact={compact} />
      {showVault && <VaultBadge id={item.vault_id} />}
      {item.favorite && (
        <StarIcon aria-hidden className="size-3.5 shrink-0 fill-favorite text-favorite" />
      )}
    </Link>
  );
}

function RowTitle({ item, compact }: { item: ItemSummary; compact: boolean }) {
  return (
    <span className={cn("min-w-0 flex-1", compact && "md:flex md:items-baseline md:gap-2")}>
      {/* Compact: one line; the subtitle gives way to the whole title. */}
      <span
        className={cn("block truncate text-sm font-medium", compact && "md:max-w-full md:shrink-0")}
      >
        {item.title}
      </span>
      {item.subtitle && (
        <span
          className={cn(
            "block truncate text-xs text-muted-foreground",
            compact && "md:min-w-0 md:flex-1",
          )}
        >
          {item.subtitle}
        </span>
      )}
    </span>
  );
}
