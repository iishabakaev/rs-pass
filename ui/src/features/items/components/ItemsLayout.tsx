import { Trans } from "@lingui/react/macro";
import { cn } from "cn";
import type { ReactNode } from "react";
import type { ItemsSearch } from "../types/search";
import { FiltersDrawer } from "./FiltersDrawer";
import { ItemList } from "./ItemList";
import { ItemsSidebar } from "./ItemsSidebar";

interface ItemsLayoutProps {
  search: ItemsSearch;
  /** An item, editor or new item is open: narrow windows show it instead of the list. */
  detail: boolean;
  /** Above the rows of All items (setup checklist). */
  top?: ReactNode;
  children: ReactNode;
}

export function ItemsLayout({ search, detail, top, children }: ItemsLayoutProps) {
  return (
    <div className="grid h-full min-h-0 grid-cols-[minmax(0,1fr)] md:grid-cols-[18rem_minmax(0,1fr)] lg:grid-cols-[15rem_20rem_minmax(0,1fr)]">
      {!detail && (
        <h1 className="sr-only max-md:hidden">
          <Trans>Items</Trans>
        </h1>
      )}
      <aside className="hidden min-h-0 overflow-y-auto border-r bg-sidebar lg:block">
        <ItemsSidebar search={search} />
      </aside>
      <div className={cn("min-h-0 flex-col md:flex md:border-r", detail ? "hidden" : "flex")}>
        <ItemList search={search} filters={<FiltersDrawer search={search} />} top={top} />
      </div>
      <div className={cn("min-h-0 overflow-y-auto md:block", !detail && "hidden")}>{children}</div>
    </div>
  );
}
