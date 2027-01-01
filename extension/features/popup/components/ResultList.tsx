import { Trans, useLingui } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@ui/components/ui/dropdown-menu";
import { cn } from "cn";
import type { CopyField, CustomHotpSource, Suggestion } from "@/lib/bridge/protocol";

interface ResultListProps {
  id: string;
  items: Suggestion[];
  picked: Suggestion | undefined;
  onPick: (id: string) => void;
  /** `addSite`: a search result for another site; the desktop adds the tab's site first. */
  onFill: (id: string, addSite?: boolean) => void;
  onCopy: (id: string, field: CopyField) => void;
  onConsumeHotp: (id: string, source?: CustomHotpSource) => void;
  hotpPending: boolean;
  unlocked: boolean;
}

export const optionId = (listId: string, itemId: string) => `${listId}-${itemId}`;

/**
 * Two columns sharing rows (subgrid): the listbox the search box drives, and per row "Fill" and
 * a copy menu. Option elements hold no controls (their content is presentational); the buttons
 * beside them follow in Tab order, Fill first.
 */
export function ResultList({
  id,
  items,
  picked,
  onPick,
  onFill,
  onCopy,
  onConsumeHotp,
  hotpPending,
  unlocked,
}: ResultListProps) {
  const { t } = useLingui();
  if (items.length === 0) return null;
  const rows = { gridRow: `span ${items.length}` };
  return (
    <div
      className="grid max-h-96 grid-cols-[minmax(0,1fr)_auto] gap-x-1 gap-y-1 overflow-y-auto"
      style={{ gridTemplateRows: `repeat(${items.length}, auto)` }}
    >
      <div
        id={id}
        role="listbox"
        aria-label={t`Results`}
        className="grid grid-rows-subgrid"
        style={rows}
      >
        {items.map((item) => (
          // biome-ignore lint/a11y/useKeyWithClickEvents: keys go through the search box (aria-activedescendant)
          <div
            key={item.id}
            id={optionId(id, item.id)}
            role="option"
            tabIndex={-1}
            aria-selected={item.id === picked?.id}
            className={cn(
              "flex min-w-0 cursor-default flex-col justify-center rounded-md px-2 py-1",
              item.id === picked?.id && "bg-accent text-accent-foreground",
            )}
            onMouseMove={() => onPick(item.id)}
            onClick={() =>
              item.kind === "login" && (!unlocked || item.match !== null) && onFill(item.id)
            }
          >
            <span className="truncate font-medium">{item.title}</span>
            {item.username && (
              <span className="truncate text-muted-foreground">{item.username}</span>
            )}
          </div>
        ))}
      </div>
      <div className="grid grid-rows-subgrid" style={rows}>
        {items.map((item) => (
          <RowActions
            key={item.id}
            item={item}
            onFill={onFill}
            onCopy={onCopy}
            onConsumeHotp={onConsumeHotp}
            hotpPending={hotpPending}
            unlocked={unlocked}
          />
        ))}
      </div>
    </div>
  );
}

function RowActions({
  item,
  onFill,
  onCopy,
  onConsumeHotp,
  hotpPending,
  unlocked,
}: Pick<ResultListProps, "onFill" | "onCopy" | "onConsumeHotp" | "hotpPending" | "unlocked"> & {
  item: Suggestion;
}) {
  const { t } = useLingui();
  const title = item.title;
  const customHotps = item.custom_hotps ?? [];
  const hasHotp = item.has_hotp === true || customHotps.length > 0;
  const copies: { field: CopyField; label: string }[] = [
    ...(item.username ? [{ field: "username" as const, label: t`Copy username` }] : []),
    ...(item.has_password ? [{ field: "password" as const, label: t`Copy password` }] : []),
    ...(item.has_totp ? [{ field: "totp" as const, label: t`Copy code` }] : []),
  ];
  return (
    <fieldset className="flex items-center gap-1" aria-label={t`Actions for ${title}`}>
      {!unlocked && item.kind === "login" && (
        <Button size="xs" onClick={() => onFill(item.id)}>
          <Trans>Unlock to fill</Trans>
        </Button>
      )}
      {unlocked && item.kind === "login" && item.match !== null && (
        <Button size="xs" onClick={() => onFill(item.id)}>
          <Trans>Fill</Trans>
        </Button>
      )}
      {unlocked && item.match === null && item.kind === "login" && (
        <Button
          size="xs"
          variant="outline"
          title={t`Fill and add this site to ${title}`}
          onClick={() => onFill(item.id, true)}
        >
          <Trans>Fill and add site</Trans>
        </Button>
      )}
      {unlocked && (copies.length > 0 || hasHotp) && (
        <DropdownMenu>
          <DropdownMenuTrigger
            render={<Button variant="ghost" size="icon-xs" aria-label={t`Copy from ${title}`} />}
          >
            <span aria-hidden>…</span>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end">
            {copies.map(({ field, label }) => (
              <DropdownMenuItem key={field} onClick={() => onCopy(item.id, field)}>
                {label}
              </DropdownMenuItem>
            ))}
            {item.has_hotp === true && (
              <DropdownMenuItem
                className="max-w-72 whitespace-normal"
                disabled={hotpPending}
                onClick={() => onConsumeHotp(item.id)}
              >
                <Trans>Generate and copy next code</Trans>
              </DropdownMenuItem>
            )}
            {customHotps.map(({ label, source }) => (
              <DropdownMenuItem
                key={JSON.stringify(source)}
                className="max-w-72 flex-col items-start whitespace-normal"
                disabled={hotpPending}
                onClick={() => onConsumeHotp(item.id, source)}
              >
                <span className="break-all font-medium">{label}</span>
                <span>
                  <Trans>Generate and copy next code</Trans>
                </span>
              </DropdownMenuItem>
            ))}
            {hasHotp && (
              <p className="max-w-72 px-2 py-1 text-xs text-muted-foreground">
                <Trans>
                  Each click advances the counter. Failed delivery may skip a code. Use one device
                  and sync before switching.
                </Trans>
              </p>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </fieldset>
  );
}
