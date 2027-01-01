import { expect, it } from "vitest";
import { setLastUsed } from "./last-used";
import { createQueryClient } from "./query-client";

it("keeps the two vaults' Quick Access timestamps separate for a repeated item ID", () => {
  const client = createQueryClient();
  const key = ["items", "list", { with_trash: true }];
  const rows = ["personal", "work"].map((vault_id) => ({ vault_id, id: "same", last_used: null }));
  client.setQueryData(key, rows);
  setLastUsed(client, [
    { id: "work:same", at: 100 },
    { id: "personal:same", at: 200 },
  ]);
  expect(client.getQueryData(key)).toMatchObject([{ last_used: 200 }, { last_used: 100 }]);
  setLastUsed(client, [{ id: "work:same", at: 300 }]);
  expect(client.getQueryData(key)).toMatchObject([{ last_used: null }, { last_used: 300 }]);
});
