import {
  keepPreviousData,
  queryOptions,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  BackendError,
  type BatchOp,
  backend,
  type ItemFilter,
  type ItemInput,
  type ItemSummary,
  itemKey,
  type OpenTarget,
} from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useSecretAction } from "@/lib/secret-action";

const itemKeys = {
  all: ["items"] as const,
  list: (filter: ItemFilter) => ["items", "list", filter] as const,
  detail: (id: string) => ["items", "detail", id] as const,
  history: (id: string) => ["items", "history", id] as const,
  search: (query: string, filter: ItemFilter, limit: number | null) =>
    ["items", "search", query, filter, limit] as const,
};

/** Scope the feature's rows without changing the raw IDs shared with export and sharing. */
export function scopedItem<T extends { id: string; vault_id: string }>(item: T): T {
  return { ...item, id: itemKey(item.vault_id, item.id) };
}

const scopedRows = (items: ItemSummary[]) => items.map(scopedItem);

const itemListQuery = (filter: ItemFilter) =>
  queryOptions({
    queryKey: itemKeys.list(filter),
    queryFn: () => backend.itemList(filter),
    select: scopedRows,
  });

export const itemQuery = (id: string) =>
  queryOptions({
    queryKey: itemKeys.detail(id),
    queryFn: () => backend.itemGet(id),
    select: scopedItem,
  });

export const useItemList = (filter: ItemFilter) => useQuery(itemListQuery(filter));
export const useItem = (id: string) => useQuery(itemQuery(id));
/** Ranked ids of the items in `filter` matching `query` (Rust index search); off for "". While
 * the query is typed on, the previous answer stays until the next one arrives. */
export const useItemSearchIds = (query: string, filter: ItemFilter, limit: number | null) =>
  useQuery({
    queryKey: itemKeys.search(query, filter, limit),
    queryFn: () => backend.itemSearch(query, filter, limit),
    enabled: query !== "",
    placeholderData: (previous, previousQuery) => {
      const before = previousQuery?.queryKey[2] ?? "";
      const typedOn = before !== "" && (query.startsWith(before) || before.startsWith(query));
      return query !== "" && typedOn ? keepPreviousData(previous) : undefined;
    },
  });
export const useItemHistory = (id: string, enabled: boolean) =>
  useQuery({
    queryKey: itemKeys.history(id),
    queryFn: () => backend.itemHistory(id),
    enabled,
  });

function useItemsMutation<V, R>(fn: (vars: V) => Promise<R>) {
  const client = useQueryClient();
  return useMutation({
    mutationFn: fn,
    // A move can commit the destination before the source reports failure.
    onSettled: () => client.invalidateQueries({ queryKey: itemKeys.all }),
  });
}

export type AttachmentAction = ["add"] | ["save" | "remove", string];

export function useAttachmentAction(id: string) {
  const client = useQueryClient();
  return useSecretAction(async (...[op, name]: AttachmentAction) => {
    if (op === "save") return backend.itemAttachmentSave(id, name);
    if (op === "remove") await backend.itemAttachmentRemove(id, name);
    if (op === "add" && !(await backend.itemAttachmentAdd(id))) return false;
    await client.invalidateQueries({ queryKey: itemKeys.all });
    return true;
  });
}

export const useTrashItem = () => useItemsMutation((id: string) => backend.itemTrash(id));
export const useRestoreItem = () => useItemsMutation((id: string) => backend.itemRestore(id));
export const usePurgeItem = () => useItemsMutation((id: string) => backend.itemPurge(id));
/** Follow the committed copy even when the target assigned a fresh ID. */
export const useMoveItem = () =>
  useItemsMutation(({ id, target }: { id: string; target: string }) =>
    backend.itemMove(id, target).then((saved) => itemKey(target, saved)),
  );
/** Deletes one passkey of a login (an edit: the version before keeps it in history). */
export const useDeletePasskey = () =>
  useItemsMutation(({ id, credentialId }: { id: string; credentialId: string }) =>
    backend.itemPasskeyDelete(id, credentialId),
  );
export const useRestoreVersion = () =>
  useItemsMutation(({ id, version }: { id: string; version: string }) =>
    backend.itemHistoryRestore(id, version),
  );

/** Create (`id` null; in `vault`, personal by default) or update. Input may carry secrets, so it
 * bypasses the mutation cache. */
export function useSaveItem() {
  const client = useQueryClient();
  return useSecretAction(
    async (id: string | null, input: ItemInput, revision: string | undefined, vault?: string) => {
      if (id) {
        if (!revision) throw new BackendError("item_changed");
        await backend.itemUpdate(id, input, revision);
        await client.invalidateQueries({ queryKey: itemKeys.all });
        return id;
      }
      const saved = await backend.itemCreate(input, vault ?? null);
      await client.invalidateQueries({ queryKey: itemKeys.all });
      return vault ? itemKey(vault, saved) : saved;
    },
  );
}

/** Opens in the system browser; the URL comes from the stored item (Rust). */
export const openItemUrl = (id: string, target: OpenTarget) =>
  backend.itemOpenUrl(id, target).catch(toastError);

/** New item "Copy of …" in the same vault, without history or passkeys; resolves to its id. */
export const useDuplicateItem = () =>
  useItemsMutation(({ id, title }: { id: string; title: string }) =>
    backend.itemDuplicate(id, title),
  );

/** One change to many items, one transaction per vault; resolves to the number changed. */
export const useBatchItems = () =>
  useItemsMutation(({ ids, op }: { ids: string[]; op: BatchOp }) => backend.itemBatch(ids, op));

/** Deletes the trashed items of `ids` for good; resolves to the number purged. */
export const usePurgeItems = () => useItemsMutation((ids: string[]) => backend.itemPurgeMany(ids));

export const useMoveItems = () =>
  useItemsMutation(({ ids, target }: { ids: string[]; target: string }) =>
    backend.itemMoveMany(ids, target),
  );
