import { readFile } from "node:fs/promises";
import { expect, test } from "@playwright/test";
import { expectAccessible } from "../a11y";
import { createVault, mockCalls, openSettings, PASSWORD } from "../app";

const SAVE_RESULT_KEY = "rs-pass:mock-diagnostic-save";

test("reviews and saves the exact diagnostic text without internet", async ({ page, context }) => {
  const key = await createVault(page);
  await openSettings(page, "About");
  await expect(page.getByText("Version 0.1.0", { exact: true })).toBeVisible();
  await context.setOffline(true);
  expect(await mockCalls(page, "settingsDiagnosticSave")).toBe(0);
  await page.getByRole("button", { name: "Save diagnostic report…" }).click();
  const dialog = page.getByRole("dialog", { name: "Diagnostic report", exact: true });
  const report = await dialog.getByLabel("Report contents").inputValue();
  expect(report).toContain("items: ");
  expect(report).not.toContain(PASSWORD);
  expect(report).not.toContain(key);
  await expectAccessible(page);
  const downloaded = page.waitForEvent("download");
  await dialog.getByRole("button", { name: "Save…", exact: true }).click();
  const file = await downloaded;
  expect(file.suggestedFilename()).toBe("rs-pass-diagnostic-report.txt");
  const path = await file.path();
  if (!path) throw new Error("Report download has no local path");
  expect(await readFile(path, "utf8")).toBe(report);
  await expect(dialog).toHaveCount(0);
  await expect(page.getByText("Diagnostic report saved", { exact: true })).toBeVisible();
});

test("cancelled save and failed save keep the preview for retry", async ({ page }) => {
  await createVault(page);
  await openSettings(page, "About");
  await page.getByRole("button", { name: "Save diagnostic report…" }).click();
  const dialog = page.getByRole("dialog", { name: "Diagnostic report", exact: true });
  const contents = dialog.getByLabel("Report contents");
  const report = await contents.inputValue();
  for (const result of ["cancel", "error"]) {
    await page.evaluate(
      ([key, value]) => localStorage.setItem(key, value),
      [SAVE_RESULT_KEY, result],
    );
    const before = await mockCalls(page, "settingsDiagnosticSave");
    await dialog.getByRole("button", { name: "Save…", exact: true }).click();
    await expect.poll(() => mockCalls(page, "settingsDiagnosticSave")).toBe(before + 1);
    await expect(contents).toHaveValue(report);
    await expect(page.getByText("Diagnostic report saved", { exact: true })).toHaveCount(0);
    if (result === "error") {
      await expect(page.getByText("DESK-DEBUG-APP", { exact: true })).toBeVisible();
    }
  }
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
});

for (const platform of ["ios", "android"]) {
  test(`${platform}: shares reviewed diagnostics offline and keeps the preview for retry`, async ({
    page,
    context,
  }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.addInitScript(
      (platform) => localStorage.setItem("rs-pass:mock-platform", platform),
      platform,
    );
    const key = await createVault(page);
    await openSettings(page, "About");
    await expect(page.getByText("Version 0.1.0", { exact: true })).toBeVisible();
    await context.setOffline(true);
    await page.getByRole("button", { name: "Share diagnostic report…" }).click();
    const dialog = page.getByRole("dialog", { name: "Diagnostic report", exact: true });
    const contents = dialog.getByLabel("Report contents");
    const report = await contents.inputValue();
    expect(report).toContain("app: rs-pass mobile");
    expect(report).not.toContain(PASSWORD);
    expect(report).not.toContain(key);
    await expectAccessible(page);

    for (const outcome of ["cancel", "error", "share"]) {
      await page.evaluate(
        ([key, value]) => localStorage.setItem(key, value),
        [SAVE_RESULT_KEY, outcome],
      );
      const before = await mockCalls(page, "settingsDiagnosticSave");
      await dialog.getByRole("button", { name: "Share…", exact: true }).click();
      await expect.poll(() => mockCalls(page, "settingsDiagnosticSave")).toBe(before + 1);
      await expect(contents).toHaveValue(report);
      await expect(dialog.getByRole("button", { name: "Share…", exact: true })).toBeEnabled();
      await expect(page.getByText("Diagnostic report saved", { exact: true })).toHaveCount(0);
      if (outcome === "error") {
        await expect(page.getByText("MOB-DEBUG-APP", { exact: true })).toBeVisible();
      }
    }
    expect(
      await page.evaluate(
        () => (globalThis as { rsPassMockSharedReport?: string }).rsPassMockSharedReport,
      ),
    ).toBe(report);
    await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dialog).toHaveCount(0);
  });
}
