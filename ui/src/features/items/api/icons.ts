import { type QueryClient, skipToken, useQuery, useQueryClient } from "@tanstack/react-query";
import { backend, type ItemIcon } from "@/lib/backend";
import { settingsQuery } from "@/lib/settings";

/** `["item-icon"]` also names them in Settings (reset when icons are turned on or off). */
const iconKeys = {
  one: (id: string) => ["item-icon", "id", id] as const,
  batch: (ids: readonly string[]) => ["item-icon", "batch", ids] as const,
};

const FIRST_POLL_MS = 1500;
const MAX_POLL_MS = 5000;

/** Asks for the icons of `ids` without an answer yet; resolves to how many stay pending. */
async function askIcons(client: QueryClient, ids: readonly string[]): Promise<number> {
  const open = ids.filter((id) => client.getQueryData<ItemIcon>(iconKeys.one(id))?.pending ?? true);
  if (open.length === 0) return 0;
  const icons = await backend.itemIcons(open);
  for (const icon of icons) client.setQueryData(iconKeys.one(icon.id), icon);
  return icons.filter((i) => i.pending).length;
}

/**
 * Site icons of the logins on screen (`ids`, stable while they do not change): one
 * `item_icons` call for those not answered yet, then one timer re-asks for the pending ones,
 * backing off 1.5 → 5 s. Nothing while website icons are off. Rows read the answers with
 * {@link useItemIconUrl}.
 */
export function useItemIcons(ids: readonly string[]): void {
  const client = useQueryClient();
  const { data: settings } = useQuery(settingsQuery);
  useQuery({
    queryKey: iconKeys.batch(ids),
    queryFn: () => askIcons(client, ids),
    enabled: settings?.favicons_enabled === true && ids.length > 0,
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: 0,
    refetchInterval: ({ state }) =>
      state.data
        ? Math.min(FIRST_POLL_MS * 1.5 ** (state.dataUpdateCount - 1), MAX_POLL_MS)
        : false,
  });
}

/** `data:` URL of item `id`'s icon once {@link useItemIcons} has it; never fetches itself. */
export function useItemIconUrl(id: string): string | null {
  const { data } = useQuery<ItemIcon>({
    queryKey: iconKeys.one(id),
    queryFn: skipToken,
    staleTime: Number.POSITIVE_INFINITY,
  });
  return data?.url ?? null;
}
