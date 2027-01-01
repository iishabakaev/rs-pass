import { z } from "zod";
import { ITEM_KINDS, type ItemFilter, type ItemSummary } from "@/lib/backend";

export const itemsSearchSchema = z.object({
  /** `passkeys`: logins holding a passkey (listed with the types). */
  view: z.enum(["favorites", "passkeys", "trash"]).optional().catch(undefined),
  kind: z.enum(ITEM_KINDS).optional().catch(undefined),
  tag: z.string().optional().catch(undefined),
  q: z.string().optional().catch(undefined),
  /** One vault; all vaults of the account when absent. */
  vault: z.string().optional().catch(undefined),
});

export type ItemsSearch = z.infer<typeof itemsSearchSchema>;

/** The one `item_list` (active and trashed items), shared by the list, the sidebar and Quick
 * Access; views filter it (`matchesSearch`). */
export const ALL_ITEMS: ItemFilter = { with_trash: true };

/** Scope of `item_search` for the view: its ids are mapped onto the filtered list. */
export function searchToFilter(search: ItemsSearch): ItemFilter {
  return search.view === "trash" ? { trashed: true } : {};
}

export function matchesSearch(item: ItemSummary, search: ItemsSearch): boolean {
  return (
    item.trashed === (search.view === "trash") &&
    (search.view !== "favorites" || item.favorite) &&
    (search.view !== "passkeys" || item.has_passkey === true) &&
    (!search.kind || item.kind === search.kind) &&
    (!search.tag || item.tags.includes(search.tag)) &&
    (!search.vault || item.vault_id === search.vault)
  );
}
