import {
  hashKey,
  MutationCache,
  QueryCache,
  QueryClient,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { callBridge } from "@/lib/bridge/call";
import type { InternalResponse, PopupFillResult } from "@/lib/bridge/internal";
import { BridgeError } from "@/lib/bridge/native-client";
import type { CopyField, CustomHotpSource, Result, Suggestion } from "@/lib/bridge/protocol";
import { errorCode } from "../error-text";

/** Query/mutation data never contains secrets: fill results go straight to the tab. */
async function unwrap<T>(res: Promise<InternalResponse<T>>): Promise<T> {
  const r = await res;
  if (!r.ok) throw new BridgeError(r.error);
  return r.result;
}

export const statusKey = ["status"] as const;
export const itemsKey = ["items"] as const;

const STATE_ERRORS = new Set(["locked", "not_paired", "desktop_not_running", "host_missing"]);

export function createPopupQueryClient(): QueryClient {
  const refreshStatus = (err: unknown): void => {
    if (STATE_ERRORS.has(errorCode(err)))
      void client.invalidateQueries({ queryKey: statusKey, exact: true });
  };
  const client = new QueryClient({
    // The paired desktop is reached over native messaging even when the browser is offline.
    defaultOptions: {
      queries: { networkMode: "always" },
      mutations: { networkMode: "always" },
    },
    queryCache: new QueryCache({
      onError: (err, query) => {
        if (query.queryHash !== hashKey(statusKey)) refreshStatus(err);
      },
    }),
    mutationCache: new MutationCache({ onError: refreshStatus }),
  });
  return client;
}

export const useStatus = () =>
  useQuery({ queryKey: statusKey, queryFn: () => unwrap(callBridge("status")), retry: false });

/** Empty query = suggestions for the active tab; else fuzzy search. */
export function useItems(query: string, unlocked: boolean) {
  const qc = useQueryClient();
  return useQuery({
    queryKey: [...itemsKey, unlocked, query],
    retry: false,
    queryFn: async ({ signal }): Promise<Result<"suggest">> => {
      if (query) {
        const result = await unwrap<Result<"search">>(callBridge("search", { query }));
        signal.throwIfAborted();
        return { unlocked, items: result.items };
      }
      const res = await callBridge("suggest");
      signal.throwIfAborted();
      if (!res.ok && res.error === "no_tab") return { unlocked, items: [] };
      const result = await unwrap(Promise.resolve(res));
      if (result.unlocked !== unlocked)
        qc.setQueryData<Result<"status">>(statusKey, (status) =>
          status ? { ...status, unlocked: result.unlocked } : status,
        );
      return result;
    },
  });
}

export function usePair() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (code: string) => unwrap(callBridge("pair", { code })),
    onSettled: () => qc.invalidateQueries({ queryKey: statusKey }),
  });
}

/** `addSite`: the login does not match the tab yet; the desktop adds the tab's site first. */
export const useFill = () =>
  useMutation({
    mutationFn: ({
      row,
      addSite = false,
      ticket,
    }: {
      row: Suggestion;
      addSite?: boolean;
      ticket?: string;
    }) =>
      unwrap(
        callBridge<"fill", PopupFillResult>("fill", {
          id: row.id,
          page: row.page,
          vault: row.vault,
          revision: row.revision,
          ticket,
          ...(addSite && { add_site: true }),
        }),
      ),
  });

export const useCopy = () =>
  useMutation({
    mutationFn: (v: { id: string; field: CopyField }) => unwrap(callBridge("copy", v)),
  });

/** A failed delivery can follow a committed counter update; always refresh metadata. */
export function useConsumeHotp() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, source }: { id: string; source?: CustomHotpSource }) =>
      source === undefined
        ? unwrap(callBridge("consume_hotp", { id }))
        : unwrap(callBridge("consume_custom_hotp", { id, source })),
    networkMode: "always",
    retry: false,
    onSettled: () => qc.invalidateQueries({ queryKey: itemsKey }),
  });
}

/** The desktop syncs every attached vault; then the list may have changed. */
export function useSync() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => unwrap(callBridge("sync")),
    onSuccess: () => qc.invalidateQueries({ queryKey: itemsKey }),
  });
}

export const useOpenApp = () => useMutation({ mutationFn: () => unwrap(callBridge("open_app")) });

/** The desktop generates by its generator defaults and copies; the value never reaches the popup. */
export const useGenerate = () =>
  useMutation({ mutationFn: () => unwrap(callBridge("generate", { copy: true })) });
