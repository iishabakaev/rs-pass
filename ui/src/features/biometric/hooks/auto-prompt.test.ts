import { describe, expect, it } from "vitest";
import { AUTO_PROMPT_COOLDOWN_MS, createAutoPromptGate } from "./auto-prompt";

describe("biometric auto-prompt gate", () => {
  it("prompts once per return to the app", () => {
    const gate = createAutoPromptGate(() => 0);
    expect(gate.claim()).toBe(true);
    expect(gate.claim()).toBe(false); // remounted unlock screen, same visit
    gate.hidden();
    expect(gate.claim()).toBe(true);
  });

  it("never while a prompt runs or right after one ended", () => {
    let now = 0;
    const gate = createAutoPromptGate(() => now);
    gate.begin();
    gate.hidden();
    expect(gate.claim()).toBe(false);
    now = 1_000;
    gate.end();
    now += AUTO_PROMPT_COOLDOWN_MS - 1;
    expect(gate.claim()).toBe(false);
    now += 1;
    expect(gate.claim()).toBe(true);
  });
});
