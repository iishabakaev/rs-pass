import { QueryClient } from "@tanstack/react-query";
import { expect, it } from "vitest";
import { setVaultStatus, vaultStatusQuery } from "../api/status";
import { forgetVault } from "./useLockVault";

const BIOMETRIC = ["biometric", "status"];

it("forgets the vault once: a later pass keeps the lock screen's queries", async () => {
  const client = new QueryClient();
  setVaultStatus(client, "unlocked");
  client.setQueryData(["items"], ["secret"]);
  await Promise.all([forgetVault(client), forgetVault(client)]);
  expect(client.getQueryData(["items"])).toBeUndefined();
  expect(client.getQueryData(["vault", "status"])).toBe("locked");

  // The lock screen asks for the biometric status; the second lock path must not cancel it.
  const status = client.fetchQuery({ queryKey: BIOMETRIC, queryFn: async () => "available" });
  await forgetVault(client);
  await expect(status).resolves.toBe("available");
  expect(client.getQueryData(BIOMETRIC)).toBe("available");
});

it("ignores an unlocked status sent before the lock event reached the focused window", async () => {
  const client = new QueryClient();
  setVaultStatus(client, "locked");
  let release!: () => void;
  const delayed = new Promise<"unlocked">((resolve) => {
    release = () => resolve("unlocked");
  });
  const read = client.fetchQuery({
    queryKey: vaultStatusQuery.queryKey,
    queryFn: () => delayed,
    staleTime: 0,
  });
  await forgetVault(client);
  release();
  await read;
  expect(client.getQueryData(vaultStatusQuery.queryKey)).toBe("locked");
});
