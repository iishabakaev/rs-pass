import { Drawer } from "@base-ui/react/drawer";
import { useLingui } from "@lingui/react/macro";
import { ListFilterIcon, XIcon } from "lucide-react";
import { useState } from "react";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import { KINDS } from "../types/kinds";
import type { ItemsSearch } from "../types/search";
import { ItemsSidebar } from "./ItemsSidebar";

function useFilterLabel(search: ItemsSearch): string {
  const { t, i18n } = useLingui();
  if (search.view === "favorites") return t`Favorites`;
  if (search.view === "trash") return t`Trash`;
  if (search.view === "passkeys") return t`Passkeys`;
  if (search.kind) return i18n._(KINDS[search.kind].plural);
  return search.tag ?? t`All items`;
}

/** Below `lg`: the items sidebar (vaults, favorites, types, tags, trash) as a left drawer. */
export function FiltersDrawer({ search }: { search: ItemsSearch }) {
  const { t } = useLingui();
  const [open, setOpen] = useState(false);
  const label = useFilterLabel(search);
  return (
    <Drawer.Root open={open} onOpenChange={setOpen} swipeDirection="left">
      <Drawer.Trigger
        render={<Button variant="outline" className="min-w-0 flex-1 justify-start lg:hidden" />}
      >
        <ListFilterIcon />
        <span className="sr-only">{t`Filters:`} </span>
        <span className="truncate">{label}</span>
      </Drawer.Trigger>
      <Drawer.Portal>
        <Drawer.Backdrop className="fixed inset-0 z-50 bg-black/30 transition-opacity duration-300 data-ending-style:opacity-0 data-starting-style:opacity-0" />
        <Drawer.Viewport className="fixed inset-0 z-50 flex">
          <Drawer.Popup className="h-full w-72 max-w-[85vw] overflow-y-auto overscroll-contain bg-sidebar pt-[env(safe-area-inset-top)] pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] text-sidebar-foreground shadow-lg outline-none transition-transform duration-300 [transform:translateX(var(--drawer-swipe-movement-x))] data-ending-style:[transform:translateX(-100%)] data-starting-style:[transform:translateX(-100%)] data-swiping:duration-0">
            <div className="flex items-center justify-between px-3 pt-2">
              <Drawer.Title className="px-2 text-base font-semibold">{t`Filters`}</Drawer.Title>
              <Drawer.Close
                render={<IconButton variant="ghost" size="icon" label={t`Close filters`} />}
              >
                <XIcon />
              </Drawer.Close>
            </div>
            <ItemsSidebar search={search} onNavigate={() => setOpen(false)} />
          </Drawer.Popup>
        </Drawer.Viewport>
      </Drawer.Portal>
    </Drawer.Root>
  );
}
