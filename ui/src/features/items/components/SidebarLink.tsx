import { Link } from "@tanstack/react-router";
import type { LucideIcon } from "lucide-react";
import type { ItemsSearch } from "../types/search";

interface SidebarLinkProps {
  search: ItemsSearch;
  active: boolean;
  icon: LucideIcon;
  count?: number;
  /** Called on activation (closes the narrow-window filters drawer). */
  onNavigate?: () => void;
  /** For screen readers after the label, e.g. "shared" beside a vault's own icon. */
  note?: string;
  /** One line; the full text is the tooltip when it is cut. */
  children: string;
}

export function SidebarLink({
  search,
  active,
  icon: Icon,
  count,
  onNavigate,
  note,
  children,
}: SidebarLinkProps) {
  // Absent filters must match too; otherwise the router marks All items current in every view.
  return (
    <Link
      to="/items"
      search={{ view: undefined, kind: undefined, tag: undefined, vault: undefined, ...search }}
      activeOptions={{ explicitUndefined: true }}
      aria-current={active ? "page" : undefined}
      onClick={onNavigate}
      className="flex items-center gap-2 rounded-md px-2 py-1.5 max-md:min-h-11 text-sm text-sidebar-foreground outline-none hover:bg-sidebar-accent/60 focus-visible:ring-2 focus-visible:ring-sidebar-ring aria-[current=page]:bg-sidebar-accent aria-[current=page]:font-medium aria-[current=page]:shadow-[inset_2px_0_0_var(--brand)]"
    >
      <Icon aria-hidden className="size-4 shrink-0 opacity-70" />
      <span className="min-w-0 truncate" title={children}>
        {children}
        {note && <span className="sr-only">, {note}</span>}
      </span>
      {count !== undefined && count > 0 && (
        <span className="ml-auto shrink-0 text-xs tabular-nums text-muted-foreground">{count}</span>
      )}
    </Link>
  );
}
