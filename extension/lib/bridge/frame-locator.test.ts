import { describe, expect, it } from "vitest";
import { FrameLocator } from "./frame-locator";
import type { SenderInfo } from "./sender-policy";

const EXT = "ext-id";
const TAB = { id: 3, url: "https://site.test/" };
const frame = (frameId: number, url: string, over: Partial<SenderInfo> = {}): SenderInfo => ({
  id: EXT,
  frameId,
  url,
  tab: { id: TAB.id },
  ...over,
});

/** Every sender claims the search as soon as it is broadcast. */
function locator(senders: SenderInfo[]) {
  const loc: FrameLocator = new FrameLocator(
    async (_tabId, msg) => {
      for (const s of senders) loc.claim({ type: "login-frame", nonce: msg.nonce }, s);
    },
    EXT,
    { graceMs: 0, capMs: 50 },
  );
  return loc;
}

describe("FrameLocator", () => {
  it("takes frame and URL from the sender and ignores claims from elsewhere", async () => {
    const found = await locator([
      frame(4, "https://other.test/", { tab: { id: 99 } }),
      frame(5, "https://evil.test/", { id: "other-extension" }),
      frame(6, "chrome-extension://ext-id/popup.html"),
      frame(8, "https://idmsa.site.test/signin"),
    ]).locate(TAB);
    expect(found).toEqual([{ id: 3, frameId: 8, url: "https://idmsa.site.test/signin" }]);
  });

  it("fills the top frame alone when it has a login form", async () => {
    const found = await locator([frame(8, "https://a.test/"), frame(0, TAB.url)]).locate(TAB);
    expect(found).toEqual([{ id: 3, frameId: 0, url: TAB.url }]);
  });
});

it("selects the explicit embedded frame even when the top frame claims first", async () => {
  const found = await locator([
    frame(0, TAB.url),
    frame(9, "https://identity.test/"),
    frame(8, "https://identity.test/"),
  ]).locate(TAB, 8);
  expect(found).toEqual([{ id: 3, frameId: 8, url: "https://identity.test/" }]);
});

it("never substitutes another form when the selected frame is absent", async () => {
  const found = await locator([frame(0, TAB.url), frame(9, "https://identity.test/")]).locate(
    TAB,
    8,
  );
  expect(found).toEqual([]);
});
