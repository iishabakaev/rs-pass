import { Trans, useLingui } from "@lingui/react/macro";
import { cn } from "cn";
import { ListChecksIcon } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useMemo, useRef } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import type { ItemSummary } from "@/lib/backend";
import { usePlatform } from "@/lib/platform";
import { useVaultList, writable } from "@/lib/vaults";
import { useWideLayout } from "@/lib/wide-layout";
import { useItemIcons } from "../api/icons";
import { useDebouncedValue } from "../hooks/useDebouncedValue";
import { useItemListKeys } from "../hooks/useItemListKeys";
import { useItemListView } from "../hooks/useItemListView";
import { useItemVirtualizer } from "../hooks/useItemVirtualizer";
import { onListKeyDown } from "../hooks/useListKeyboard";
import { type Selection, useSelection } from "../hooks/useSelection";
import { useListPrefs } from "../stores/list-prefs";
import type { ItemsSearch } from "../types/search";
import { BulkBar } from "./BulkBar";
import { EmptyList } from "./EmptyList";
import { EmptyTrashButton } from "./EmptyTrashButton";
import { ItemRow } from "./ItemRow";
import { ItemSearchBox } from "./ItemSearchBox";
import { NewItemMenu } from "./NewItemMenu";
import { SortMenu } from "./SortMenu";
import { VirtualRows } from "./VirtualRows";

interface ItemListProps {
  search: ItemsSearch;
  /** Filter control below `lg`, first in the row under the search box. */
  filters?: ReactNode;
  /** Above the rows in All items (setup checklist). */
  top?: ReactNode;
}

export function ItemList({ search, filters, top }: ItemListProps) {
  const { t } = useLingui();
  const view = useItemListView(search);
  const order = useMemo(() => view.items.map((i) => i.id), [view.items]);
  const selection = useSelection(order);
  const trash = search.view === "trash";
  const floatingNew = useFloatingNewItem() && !trash;
  const scrollRef = useRef<HTMLDivElement>(null);
  const rows = useItemVirtualizer(scrollRef, view.items, search.q);
  const renderRow = useRenderRow(search, selection);
  const shown = rows.virtualizer.getVirtualItems().map((v) => view.items[v.index]);
  useShownIcons([...view.recent, ...shown]);
  const onKeyDown = useItemListKeys(view.items, selection);

  return (
    <section aria-label={t`Items`} className="flex min-h-0 flex-col">
      <ListToolbar
        search={search}
        filters={filters}
        selection={selection}
        floatingNew={floatingNew}
      />
      {selection.active && <BulkBar selection={selection} items={view.items} trash={trash} />}
      <div
        ref={scrollRef}
        className={cn("relative min-h-0 flex-1 overflow-y-auto p-2", floatingNew && "pb-24")}
      >
        <div ref={rows.headRef}>
          {view.allItems && !search.q && top}
          <ErrorText error={view.error} />
          {!view.isPending && view.items.length === 0 && <EmptyList search={search} />}
          {view.recent.length > 0 && (
            <RecentlyUsed items={view.recent} renderRow={renderRow} onKeyDown={onKeyDown} />
          )}
        </div>
        <VirtualRows
          rows={rows}
          items={view.items}
          label={t`All items`}
          renderRow={renderRow}
          onKeyDown={onKeyDown}
        />
      </div>
      {floatingNew && <NewItemMenu floating />}
    </section>
  );
}

interface ListToolbarProps {
  search: ItemsSearch;
  filters?: ReactNode;
  selection: Selection;
  floatingNew: boolean;
}

function ListToolbar({ search, filters, selection, floatingNew }: ListToolbarProps) {
  const { t } = useLingui();
  const trash = search.view === "trash";
  return (
    // Below `lg` the filters chip shares a second row with the buttons; the search box gets the first.
    <div className="flex flex-wrap items-center gap-2 border-b p-3">
      <ItemSearchBox search={search} />
      {filters}
      <SortMenu />
      {/* Labelled, not icon-only: multi-select is easy to miss otherwise. */}
      <Button
        variant="outline"
        className="shrink-0 max-md:min-h-11"
        aria-label={t`Select items`}
        aria-pressed={selection.active}
        onClick={() => (selection.active ? selection.clear() : selection.setMode(true))}
      >
        <ListChecksIcon />
        <Trans comment="List toolbar button that turns on multi-select">Select</Trans>
      </Button>
      {!trash && !floatingNew && <NewItemMenu />}
      {trash && <EmptyTrashButton search={search} />}
    </div>
  );
}

interface RecentlyUsedProps {
  items: ItemSummary[];
  renderRow: (item: ItemSummary) => ReactNode;
  onKeyDown: (e: KeyboardEvent<HTMLElement>) => void;
}

function RecentlyUsed({ items, renderRow, onKeyDown }: RecentlyUsedProps) {
  const { t } = useLingui();
  return (
    <>
      <h2 className="px-3 pt-1 pb-1 text-xs font-medium text-muted-foreground">
        <Trans>Recently used</Trans>
      </h2>
      <ul
        aria-label={t`Recently used`}
        className="flex flex-col gap-0.5"
        onKeyDown={(e) => {
          onKeyDown(e);
          onListKeyDown(e);
        }}
      >
        {items.map((item) => (
          <li key={item.id}>{renderRow(item)}</li>
        ))}
      </ul>
      <h2 className="px-3 pt-3 pb-1 text-xs font-medium text-muted-foreground">
        <Trans>All items</Trans>
      </h2>
    </>
  );
}

/** Material: the primary action of an Android phone screen floats above the tab bar. */
function useFloatingNewItem(): boolean {
  const android = usePlatform() === "android";
  const wide = useWideLayout();
  return android && !wide;
}

/** Row props that change rarely, so memoized rows re-render only for their own change. */
function useRenderRow(search: ItemsSearch, selection: Selection) {
  const compact = useListPrefs((s) => s.density === "compact");
  const vaults = useVaultList();
  const readOnly = useMemo(
    () => new Set(vaults.filter((v) => !writable(v)).map((v) => v.id)),
    [vaults],
  );
  return (item: ItemSummary) => (
    <ItemRow
      item={item}
      showVault={!search.vault}
      readOnly={readOnly.has(item.vault_id)}
      selecting={selection.active}
      checked={selection.selected.has(item.id)}
      onToggle={selection.toggle}
      onRowClick={selection.onRowClick}
      compact={compact}
    />
  );
}

/** One icon request for the logins on screen, once scrolling settles. */
function useShownIcons(items: (ItemSummary | undefined)[]): void {
  const key = items
    .filter((i) => i?.kind === "login")
    .map((i) => i?.id)
    .join(" ");
  const settled = useDebouncedValue(key, 150);
  useItemIcons(useMemo(() => (settled ? settled.split(" ") : []), [settled]));
}
