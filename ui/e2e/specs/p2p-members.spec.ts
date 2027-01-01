import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, mockCalls, openSettings, settingsSection } from "../app";

const OFFER = `rspair1-${"q".repeat(60)}`;

for (const platform of ["desktop", "android", "ios"] as const) {
  test.describe(`${platform} invited-member pairing`, () => {
    if (platform !== "desktop") {
      test.use({ viewport: { width: 390, height: 844 }, hasTouch: true });
    }

    test("joins through the member route and offers the shared vault without owner credentials", async ({
      page,
    }) => {
      if (platform !== "desktop") {
        await page.addInitScript((value) => {
          localStorage.setItem("rs-pass:mock-platform", value);
        }, platform);
      }
      await createVault(page);
      await openSettings(page, "Vaults");
      const join = page.getByRole("region", { name: "Join a vault shared with you" });
      await join.getByRole("tab", { name: "Direct", exact: true }).click();
      await join.getByLabel("Pairing offer").fill(OFFER);
      await join.getByRole("button", { name: "Connect", exact: true }).click();
      await expect(join.getByText("482 917")).toBeVisible();
      await expectAccessible(page, `${platform} member code comparison`);
      await join.getByRole("button", { name: "Same code", exact: true }).click();
      await expect(join.getByRole("status")).toContainText("Joined Family");
      await expect(join.getByLabel("Master password")).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Rename Family", exact: true })).toBeVisible();
      expect(await mockCalls(page, "p2pMemberJoinStart")).toBe(1);
      expect(await mockCalls(page, "p2pJoinMember")).toBe(1);
      expect(await mockCalls(page, "p2pJoinStart")).toBe(0);
      expect(await mockCalls(page, "p2pJoinVault")).toBe(0);
      expect(await mockCalls(page, "p2pJoinFinish")).toBe(0);

      if (platform === "desktop") await settingsSection(page, "Sync");
      else {
        await page.getByRole("link", { name: "Settings", exact: true }).click();
        await settingsSection(page, "Sync");
      }
      await page.getByRole("button", { name: "Sync details of Family", exact: true }).click();
      await page
        .getByRole("button", { name: "Pair an invited member with Family", exact: true })
        .click();
      const dialog = page.getByRole("dialog").last();
      await expect(dialog.getByRole("img", { name: "QR code of the pairing offer" })).toBeVisible();
      await expect(dialog.getByText(/^rspair1-/)).toBeVisible();
      await expectAccessible(page, `${platform} member pairing offer`);
      expect(await mockCalls(page, "p2pMemberOffer")).toBe(1);
      expect(await mockCalls(page, "p2pOffer")).toBe(0);
      expect(await page.evaluate(() => document.documentElement.scrollWidth > innerWidth)).toBe(
        false,
      );
    });
  });
}
