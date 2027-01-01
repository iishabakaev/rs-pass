import { afterEach, expect, it } from "vitest";
import { CANCEL, PagePrompt } from "./prompt";

afterEach(() => {
  document.body.replaceChildren();
});

it("focuses a prompt without a primary action and restores page focus on Escape", async () => {
  const previous = document.createElement("input");
  document.body.append(previous);
  previous.focus();

  const prompt = new PagePrompt(document, "rs-pass-test-prompt", () => true);
  const choice = prompt.ask({
    title: "Save login?",
    note: "Choose an account.",
    actions: [{ label: "Not now", key: CANCEL }],
  });
  const [close] = prompt.buttons;
  if (!close) throw new Error("Prompt close button missing");
  expect((close.getRootNode() as ShadowRoot).activeElement).toBe(close);
  expect(close.closest("[role=dialog]")?.getAttribute("aria-describedby")).toBe("note");
  close.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));

  await expect(choice).resolves.toBe(CANCEL);
  expect(document.activeElement).toBe(previous);
});
