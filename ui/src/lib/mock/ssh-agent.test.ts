import { describe, expect, it } from "vitest";
import { createMockBackend } from "./backend";

describe("mock SSH agent", () => {
  it("lists ssh_key items while unlocked and the last list while locked", async () => {
    const backend = createMockBackend({ seed: true });
    await backend.vaultCreate("correct horse battery");
    expect((await backend.sshAgentStatus()).enabled).toBe(false);

    const on = await backend.sshAgentSetEnabled(true);
    expect(on.keys.map((k) => k.title)).toEqual(["Deploy key"]);
    expect(on.keys[0]?.hosts).toEqual(["git.example.com"]);

    await backend.vaultLock();
    expect((await backend.sshAgentStatus()).keys).toHaveLength(1);
    const off = await backend.sshAgentSetEnabled(false);
    expect(off.keys).toEqual([]);
  });
});
