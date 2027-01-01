import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { backend, itemKey } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { useBulkActions } from "../hooks/useBulkActions";
import { useItemSearch } from "../hooks/useItemSearch";
import { useSelection } from "../hooks/useSelection";
import { ALL_ITEMS } from "../types/search";
import { useItem, useItemList, useMoveItem } from "./items";

afterEach(cleanup);

it("keeps both rows and detail caches independent when filtering and selecting an ID in Work", async () => {
  await backend.vaultCreate("password");
  const work = await backend.vaultAdd("Work");
  const note = {
    kind: "note" as const,
    title: "Personal note",
    fields: {},
    tags: [],
    favorite: false,
    notes: "",
    secrets: {},
    custom: [],
  };
  const id = await backend.itemCreate(note, null);
  const personal = (await backend.itemGet(id)).vault_id;
  const client = createQueryClient();
  const workKey = itemKey(work.id, id);
  const otherKey = itemKey(personal, id);
  const { result } = renderHook(
    () => {
      const rows = (useItemList(ALL_ITEMS).data ?? []).filter(
        (row) => row.id === workKey || row.id === otherKey,
      );
      const selection = useSelection(rows.map((item) => item.id));
      const bulk = useBulkActions(selection, rows);
      const move = useMoveItem();
      const matches = useItemSearch(rows, "work", {}).found;
      const one = useItem(workKey).data;
      const other = useItem(otherKey).data;
      return { rows, matches, bulk, move, selection, one, other };
    },
    {
      wrapper: ({ children }: { children: ReactNode }) => (
        <I18nProvider i18n={i18n}>
          <QueryClientProvider client={client}>{children}</QueryClientProvider>
        </I18nProvider>
      ),
    },
  );
  await waitFor(() => expect(result.current.rows.map((row) => row.id)).toEqual([otherKey]));
  // The target committed outside this view before the move reported failure.
  const uuid = vi
    .spyOn(crypto, "randomUUID")
    .mockReturnValueOnce(id as ReturnType<typeof crypto.randomUUID>);
  try {
    expect(await backend.itemCreate({ ...note, title: "Work note" }, work.id)).toBe(id);
  } finally {
    uuid.mockRestore();
  }
  await act(async () => {
    await expect(
      result.current.move.mutateAsync({ id: otherKey, target: work.id }),
    ).rejects.toMatchObject({
      code: "already_initialized",
    });
  });
  await waitFor(() => expect(result.current.matches?.map((row) => row.id)).toEqual([workKey]));
  expect(result.current.rows.map((row) => row.id)).toEqual([otherKey, workKey]);
  expect(result.current.one?.title).toBe("Work note");
  expect(result.current.other?.title).toBe("Personal note");
  act(() => result.current.selection.toggle(workKey));
  expect(result.current.bulk.ids).toEqual([workKey]);
  await act(async () => {
    await result.current.bulk.run({ set_favorite: true });
  });
  await waitFor(() => expect(result.current.one?.favorite).toBe(true));
  expect(result.current.other?.favorite).toBe(false);
});
