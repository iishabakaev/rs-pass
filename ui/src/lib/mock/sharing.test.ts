import { beforeEach, describe, expect, it } from "vitest";
import { type Backend, BackendError, type ItemInput } from "../backend";
import { createMockBackend } from "./backend";

const KEY = `rsmk1-${"a".repeat(40)}`;
const VAULT_ID = "0b6c1a52-3f0e-4a5e-9d0e-6f2b8c7d1e4a";
const PW = "correct horse battery";

const note: ItemInput = {
  kind: "note",
  title: "Note",
  tags: [],
  favorite: false,
  notes: "",
  fields: {},
  secrets: {},
  custom: [],
};

const code = (promise: Promise<unknown>) =>
  promise.then(
    () => null,
    (e: unknown) => (e instanceof BackendError ? e.code : e),
  );

describe("mock sharing", () => {
  let backend: Backend;
  let family: string;
  beforeEach(async () => {
    backend = createMockBackend();
    await backend.vaultCreate(PW);
    family = (await backend.vaultAdd("Family")).id;
  });

  const others = async () => (await backend.vaultMembers(family)).filter((m) => !m.me);

  it("checks member keys and returns a safety number", async () => {
    const checked = await backend.memberKeyCheck(`  ${KEY.toUpperCase()} `);
    expect(checked.key).toBe(KEY);
    expect(checked.safety_number).toMatch(/^\d{5}( \d{5}){5}$/);
    expect(await code(backend.memberKeyCheck("rsmk1-short"))).toBe("invalid_input");
  });

  it("needs the master password for every membership change", async () => {
    expect(await code(backend.vaultShare(family, KEY, "viewer", "wrong"))).toBe("wrong_password");
    expect(await others()).toEqual([]);
  });

  it("invites, changes the role of and removes a member", async () => {
    await backend.vaultShare(family, KEY, "viewer", PW);
    const [member] = await others();
    expect(member).toMatchObject({ key: { key: KEY }, role: "viewer", removed: false });
    expect((await backend.vaultList()).find((v) => v.id === family)?.shared).toBe(true);

    await backend.vaultSetRole(family, member?.user_id ?? "", "editor", PW);
    expect((await others())[0]?.role).toBe("editor");

    await backend.vaultRemoveMember(family, member?.user_id ?? "", PW);
    expect((await others())[0]?.removed).toBe(true);
    expect(await code(backend.vaultSetRole(family, member?.user_id ?? "", "viewer", PW))).toBe(
      "not_member",
    );
  });

  it("refuses leaving to the creator", async () => {
    await backend.vaultShare(family, KEY, "editor", PW);
    expect(await code(backend.vaultLeave(family))).toBe("cannot_leave");
  });

  it("joins from a server as editor: no member changes", async () => {
    expect(await code(backend.vaultJoinSharedServer("http://sync.test", [VAULT_ID]))).toBe(
      "invalid_server_url",
    );
    const result = await backend.vaultJoinSharedServer("https://sync.test", [VAULT_ID, VAULT_ID]);
    expect(result.joined).toHaveLength(1);
    expect(result.joined[0]).toMatchObject({
      id: VAULT_ID,
      role: "editor",
      shared: true,
      personal: false,
    });
    expect((await backend.vaultJoinSharedServer("https://sync.test", [VAULT_ID])).present).toBe(1);
    expect(await code(backend.vaultShare(VAULT_ID, KEY, "viewer", PW))).toBe("not_owner");
    expect(await code(backend.itemCreate(note, VAULT_ID))).toBeNull();
    await backend.vaultLeave(VAULT_ID);
    expect(await code(backend.itemCreate(note, VAULT_ID))).toBe("read_only");
  });

  it("joins from a folder as viewer: read-only", async () => {
    const joined = (await backend.vaultJoinSharedFolder())?.joined[0];
    expect(joined?.role).toBe("viewer");
    expect(await code(backend.itemCreate(note, joined?.id ?? ""))).toBe("read_only");
  });

  it("reports the same masked server in sync status and a recreated vault", async () => {
    await backend.syncAttach([family], {
      kind: "server",
      url: "https://sync.test:8443/private-marker/tenant",
      registration_token: null,
    });
    const status = await backend.syncStatus(family);
    const result = await backend.vaultRecreate(family, PW);
    expect(status.server).toBe("https://sync.test:8443/…");
    expect(result.server).toBe(status.server);
    expect(JSON.stringify(result)).not.toContain("private-marker");
  });
});
