import { describe, expect, it } from "vitest";
import { safariPort } from "./host-port";

describe("safariPort", () => {
  it("delivers each reply and turns a failed send into desktop_not_running", async () => {
    const replies: unknown[] = [];
    let fail = false;
    const port = safariPort(async (msg) => {
      if (fail) throw new Error("no app extension");
      return { id: (msg as { id: number }).id, result: { paired: false } };
    });
    port.onMessage((m) => replies.push(m));
    port.post({ id: 1, method: "status" });
    fail = true;
    port.post({ id: 2, method: "status" });
    await new Promise((r) => setTimeout(r, 0));
    expect(replies).toEqual([
      { id: 1, result: { paired: false } },
      { id: 2, error: { code: "desktop_not_running" } },
    ]);
  });
});
