import { expect, test } from "@playwright/test";
import { createVault } from "../app";

test("generates passwords and passphrases with a strength estimate", async ({ page }) => {
  await createVault(page);
  await page.getByRole("link", { name: "Generator" }).click();
  const output = page.getByRole("status", { name: "Generated value" });
  await expect(output).toHaveText(/.{12,}/);
  const first = await output.innerText();
  await page.getByRole("button", { name: "Regenerate" }).click();
  await expect(output).not.toHaveText(first);
  await expect(page.getByText(/\d+ bits/)).toBeVisible();
  await page.getByRole("tab", { name: "Passphrase" }).click();
  await expect(output).toHaveText(/^\S+(\W\S+){2,}$/);
});
