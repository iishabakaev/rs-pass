import { beforeEach, describe, expect, it, vi } from "vitest";
import { type Backend, BackendError, type ItemInput } from "../backend";
import { createMockBackend } from "./backend";
import { PERSONAL_VAULT_ID } from "./state";

const PERSONAL = PERSONAL_VAULT_ID;
const PASSWORD = "correct horse battery";

const login: ItemInput = {
  kind: "login",
  title: "Example",
  tags: ["a"],
  favorite: false,
  notes: "",
  fields: { username: "me", urls: ["https://example.com"] },
  secrets: { password: "s3cret" },
  custom: [{ label: "PIN", kind: "hidden", section: null, value: "1234" }],
};

const code = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (e: unknown) => (e instanceof BackendError ? e.code : e),
  );

describe("mock backend", () => {
  let backend: Backend;
  beforeEach(async () => {
    backend = createMockBackend();
    await backend.vaultCreate(PASSWORD);
  });

  it("returns an Emergency Kit and gates vault access on lock state", async () => {
    const fresh = createMockBackend();
    expect(await fresh.vaultStatus()).toBe("uninitialized");
    const { emergency_kit } = await fresh.vaultCreate(PASSWORD);
    expect(emergency_kit.secret_key).toMatch(/^RP1(-[A-Z2-7]{5}){4}-[A-Z2-7]{6}$/);

    await fresh.vaultLock();
    expect(await fresh.vaultStatus()).toBe("locked");
    expect(await code(fresh.itemList({}))).toBe("locked");
    expect(await code(fresh.vaultUnlock("wrong", null))).toBe("wrong_password");
    expect(await code(fresh.vaultUnlock(PASSWORD, "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA"))).toBe(
      "wrong_password",
    );
    await fresh.vaultUnlock(PASSWORD, emergency_kit.secret_key.toLowerCase());
    expect(await fresh.vaultStatus()).toBe("unlocked");
  });

  it("never returns secret values from list or get", async () => {
    const id = await backend.itemCreate(login, null);
    const detail = await backend.itemGet(id);
    expect(detail.secrets).toEqual(["password"]);
    expect(detail.custom[0]?.value).toBeNull();
    expect(JSON.stringify(detail)).not.toContain("s3cret");
    expect(JSON.stringify(await backend.itemList({}))).not.toContain("s3cret");
    expect(await backend.itemReveal(id, "password")).toBe("s3cret");
    expect(await backend.itemReveal(id, "custom:0")).toBe("1234");
  });

  it("keeps absent secrets on update and records history", async () => {
    const id = await backend.itemCreate(login, null);
    const pinWithoutValue = { id: "0", label: "PIN", kind: "hidden", section: null } as const;
    await backend.itemUpdate(
      id,
      {
        ...login,
        title: "Renamed",
        secrets: {},
        custom: [pinWithoutValue],
      },
      (await backend.itemGet(id)).revision,
    );
    expect(await backend.itemReveal(id, "password")).toBe("s3cret");
    expect(await backend.itemReveal(id, "custom:0")).toBe("1234");

    const [version] = await backend.itemHistory(id);
    expect(version?.title).toBe("Example");
    await backend.itemHistoryRestore(id, version?.version ?? "");
    expect((await backend.itemGet(id)).title).toBe("Example");
  });

  it("moves items through trash before purge", async () => {
    const id = await backend.itemCreate(login, null);
    expect(await code(backend.itemPurge(id))).toBe("invalid_input");
    await backend.itemTrash(id);
    expect(await backend.itemList({})).toHaveLength(0);
    expect(await backend.itemList({ trashed: true })).toHaveLength(1);
    await backend.itemRestore(id);
    await backend.itemTrash(id);
    await backend.itemPurge(id);
    expect(await code(backend.itemGet(id))).toBe("not_found");
  });

  it("filters by kind, tag and favorite", async () => {
    await backend.itemCreate(login, null);
    await backend.itemCreate(
      {
        ...login,
        kind: "note",
        title: "Note",
        tags: ["b"],
        favorite: true,
      },
      null,
    );
    expect((await backend.itemList({ kind: "note" })).map((i) => i.title)).toEqual(["Note"]);
    expect((await backend.itemList({ tag: "a" })).map((i) => i.title)).toEqual(["Example"]);
    expect((await backend.itemList({ favorite: true })).map((i) => i.title)).toEqual(["Note"]);
  });

  it("imports only a picked file and requires export passwords", async () => {
    expect(await code(backend.importRun("bitwarden_json", null, null))).toBe("not_found");
    const file = await backend.importPick();
    const result = await backend.importRun(file?.format ?? "bitwarden_json", null, null);
    expect(result.added).toBe(1);
    expect(await backend.itemList({})).toHaveLength(1);
    expect(await code(backend.exportRun("native", "wrong", "x", null))).toBe("wrong_password");
    expect(await code(backend.exportRun("native", PASSWORD, null, null))).toBe("password_required");
    expect((await backend.exportRun("csv", PASSWORD, null, null))?.count).toBe(1);
    const cxf = await backend.exportRun("cxf", PASSWORD, null, null);
    expect(cxf?.file_name).toBe("rs-pass-export.cxf.json");
    expect(cxf?.warnings).toHaveLength(1);
  });

  it("reports weak and reused logins and gates the breach check on the opt-in", async () => {
    await backend.itemCreate({ ...login, secrets: { password: "hunter2" } }, null);
    await backend.itemCreate({ ...login, title: "Copy", secrets: { password: "hunter2" } }, null);
    const report = await backend.healthReport();
    expect(report.weak).toHaveLength(2);
    expect(report.reused[0]).toHaveLength(2);
    expect(await code(backend.healthBreachCheck())).toBe("breach_check_disabled");
    await backend.settingsSet({ ...(await backend.settingsGet()), breach_check_enabled: true });
    expect((await backend.healthBreachCheck()).map((b) => b.count)).toEqual([17_043, 17_043]);
  });

  it("hides and restores a passkey upgrade for a supported login", async () => {
    const item = await backend.itemCreate(
      { ...login, fields: { urls: ["https://github.com"] } },
      null,
    );
    const ids = async () => (await backend.healthReport()).passkey_upgrades.map((s) => s.id);
    expect(await ids()).toContain(item);
    await backend.healthDismiss(item, "passkey_upgrade");
    expect(await ids()).not.toContain(item);
    expect(
      (await backend.healthReport()).dismissed.some(
        (d) => d.item.id === item && d.finding === "passkey_upgrade",
      ),
    ).toBe(true);
    await backend.healthRestore(item, "passkey_upgrade");
    expect(await ids()).toContain(item);
  });

  const server = (url: string) => ({ kind: "server", url, registration_token: null }) as const;

  it("syncs only after a folder is attached", async () => {
    expect(await code(backend.syncNow(PERSONAL))).toBe("not_attached");
    expect((await backend.syncStatus(PERSONAL)).folder).toBeNull();
    const result = await backend.syncAttach([PERSONAL], { kind: "folder" });
    expect(result?.attached).toEqual([PERSONAL]);
    const status = await backend.syncStatus(PERSONAL);
    expect(status.folder).toBeTruthy();
    expect(status.last_sync).toBeTruthy();
    expect((await backend.syncDevices(PERSONAL)).filter((d) => d.current)).toHaveLength(1);
  });

  it("syncs through iCloud Drive on iOS, not on this desktop mock", async () => {
    expect(await backend.syncIcloudSupported()).toBe(false);
    expect(await code(backend.syncAttach([PERSONAL], { kind: "icloud" }))).toBe(
      "icloud_unavailable",
    );
    const ios = createMockBackend({ platform: "ios" });
    await ios.vaultCreate(PASSWORD);
    expect(await ios.syncIcloudSupported()).toBe(true);
    expect((await ios.syncAttach([PERSONAL], { kind: "icloud" }))?.attached).toEqual([PERSONAL]);
    expect((await ios.syncStatus(PERSONAL)).folder).toMatch(/iCloud~dev~rs-pass/);
  });

  it("combines a folder and server and disconnects them independently", async () => {
    await backend.syncAttach([PERSONAL], { kind: "folder" });
    expect(await backend.syncUsage(PERSONAL)).toBeNull();
    await backend.syncAttach([PERSONAL], server("https://sync.test"));
    const attached = await backend.syncStatus(PERSONAL);
    expect(attached.folder).toBeTruthy();
    expect(attached.server).toBe("https://sync.test");
    const detached = await backend.syncDetach(PERSONAL, "folder");
    expect(detached.folder).toBeNull();
    expect(detached.server).toBe(attached.server);
    expect(await code(backend.syncAttach([PERSONAL], server("http://sync.test")))).toBe(
      "invalid_server_url",
    );
    await backend.syncAttach([PERSONAL], server("https://sync.test"));
    const status = await backend.syncStatus(PERSONAL);
    expect(status.server).toBe("https://sync.test");
    expect(status.vault_id).toBeTruthy();
    expect(await backend.syncUsage(PERSONAL)).toEqual({
      stored_bytes: 1_000_000,
      quota_bytes: 10_000_000,
      device_count: 2,
      device_limit: 10,
    });
    expect(await backend.syncStatus(PERSONAL)).toEqual(status);
  });

  it("sets up several vaults at once and lists later failures per vault", async () => {
    const work = (await backend.vaultAdd("Work")).id;
    const family = (await backend.vaultAdd("Family")).id;
    await backend.syncAttach([family], server("https://family.test"));
    const result = await backend.syncAttach([PERSONAL, work, family], server("https://sync.test"));
    expect(result?.attached).toEqual([PERSONAL, work]);
    expect(result?.failed).toEqual([
      {
        vault: family,
        error: { code: "already_attached", diagnostic: "DESK-SYNC-VAULT-ATTACHED" },
      },
    ]);
    const all = await backend.syncNowAll();
    expect(all.attached).toBe(3);
  });

  it("joins a vault from a sync server by vault id", async () => {
    const { vault_id } = await backend.syncStatus(PERSONAL);
    const fresh = createMockBackend();
    const key = "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA";
    expect(await code(fresh.syncJoinServer("https://sync.test", "other", PASSWORD, key))).toBe(
      "folder_no_vault",
    );
    await fresh.syncJoinServer("https://sync.test", vault_id, PASSWORD, key);
    expect(await fresh.vaultStatus()).toBe("unlocked");
    expect((await fresh.syncStatus(PERSONAL)).server).toBe("https://sync.test");
  });

  it("adds and renames vaults, creates and moves items between them", async () => {
    const work = await backend.vaultAdd(" Work ");
    expect(work.name).toBe("Work");
    expect(await code(backend.vaultAdd("work"))).toBe("vault_name_taken");
    const id = await backend.itemCreate(login, work.id);
    expect((await backend.itemList({ vault: work.id })).map((i) => i.id)).toEqual([id]);
    expect(await backend.itemList({ vault: PERSONAL })).toHaveLength(0);
    const moved = await backend.itemMove(id, PERSONAL);
    expect(moved).toBe(id);
    expect((await backend.itemGet(moved)).vault_id).toBe(PERSONAL);
    await backend.vaultRename(work.id, "Family");
    expect((await backend.vaultList()).map((v) => [v.name, v.personal])).toEqual([
      ["Personal", true],
      ["Family", false],
    ]);
  });

  it("joins a vault from a picked folder on first run", async () => {
    const fresh = createMockBackend();
    expect(await code(fresh.syncJoin(PASSWORD, "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA"))).toBe(
      "not_found",
    );
    await fresh.syncJoinPick();
    await fresh.syncJoin(PASSWORD, "RP1-AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA");
    expect(await fresh.vaultStatus()).toBe("unlocked");
  });
});

it("resolves scoped actions and search results while refusing an ambiguous ID", async () => {
  const backend = createMockBackend();
  await backend.vaultCreate(PASSWORD);
  const work = await backend.vaultAdd("Work");
  const id = await backend.itemCreate(login, null);
  const uuid = vi
    .spyOn(crypto, "randomUUID")
    .mockReturnValueOnce(id as ReturnType<typeof crypto.randomUUID>);
  try {
    expect(await backend.itemCreate({ ...login, title: "Work example" }, work.id)).toBe(id);
  } finally {
    uuid.mockRestore();
  }
  const source = `${work.id}:${id}`;
  const dest = `${PERSONAL}:${id}`;
  expect(await code(backend.itemGet(id))).toBe("not_found");
  expect(await code(backend.itemBatch([id], "trash"))).toBe("not_found");
  await backend.settingsSet({ ...(await backend.settingsGet()), favicons_enabled: true });
  const [ambiguous, icon] = await backend.itemIcons([id, source]);
  expect(ambiguous?.url).toBeNull();
  expect(icon?.url).toBeTruthy();
  expect(await code(backend.itemMoveMany([source], PERSONAL))).toBe("already_initialized");
  expect(await backend.itemSearch("work", {}, null)).toEqual([source]);
  expect(await backend.itemBatch([source], { set_favorite: true })).toBe(1);
  expect((await backend.itemGet(dest)).favorite).toBe(false);
  expect((await backend.itemGet(source)).favorite).toBe(true);
  await backend.itemTrash(source);
  await backend.itemPurge(source);
  expect(await code(backend.itemGet(source))).toBe("not_found");
  expect((await backend.itemGet(id)).vault_id).toBe(PERSONAL);
});

it("connects rekey preparation, restore status and generator entry IDs through the shared mock", async () => {
  const mock = createMockBackend();
  await mock.vaultCreate(PASSWORD);
  const proposed = await mock.accountRekeyPrepare(PASSWORD);
  const changed = await mock.accountRekey(PASSWORD, proposed.secret_key, null);
  expect(changed.switched.map((row) => row.vault_id)).toEqual([PERSONAL]);
  const restored = await mock.vaultRestore(PASSWORD);
  expect(restored).toMatchObject({ vault_id: PERSONAL, status: { phase: "local" } });
  expect(await mock.vaultRestoreStatus(PERSONAL)).toEqual(restored?.status);
  await mock.generatorHistoryAdd("first");
  const [selected] = await mock.generatorHistory();
  if (!selected) throw new Error("Missing generator entry");
  await mock.generatorHistoryAdd("second");
  expect(await mock.generatorHistoryReveal(selected.id)).toBe("first");
  await mock.vaultLock();
  expect(await code(mock.vaultRestoreStatus(PERSONAL))).toBe("locked");
  expect(await code(mock.accountRekeyPrepare(PASSWORD))).toBe("locked");
});
