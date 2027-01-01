import type { Page } from "@playwright/test";

/**
 * Text around a visible extension prompt or inline menu. It lives in a closed shadow root, out of reach of
 * Playwright locators; the browser's accessibility tree still shows it (as to screen readers).
 */
export async function promptText(
  page: Page,
  host:
    | "rs-pass-save-login"
    | "rs-pass-menu"
    | "rs-pass-frame-confirm"
    | "rs-pass-frame-passkey" = "rs-pass-save-login",
): Promise<string> {
  if ((await page.locator(host).count()) === 0) return "";
  const cdp = await page.context().newCDPSession(page);
  try {
    const { nodes } = (await cdp.send("Accessibility.getFullAXTree")) as {
      nodes: { name?: { value?: unknown } }[];
    };
    return nodes.map((n) => (typeof n.name?.value === "string" ? n.name.value : "")).join("\n");
  } finally {
    await cdp.detach();
  }
}

export async function focusedPromptButton(page: Page): Promise<string> {
  const cdp = await page.context().newCDPSession(page);
  try {
    const { nodes } = (await cdp.send("Accessibility.getFullAXTree")) as {
      nodes: {
        role?: { value?: unknown };
        name?: { value?: unknown };
        properties?: { name: string; value: { value?: unknown } }[];
      }[];
    };
    const focused = nodes.find(
      (node) =>
        node.role?.value === "button" &&
        node.properties?.some(
          (property) => property.name === "focused" && property.value.value === true,
        ),
    );
    return String(focused?.name?.value ?? "");
  } finally {
    await cdp.detach();
  }
}

/** Submits the served login form (a GET form: the next page load continues the prompt). */
export async function submitLogin(page: Page, origin: string, username: string, password: string) {
  await page.goto(`${origin}/login`);
  await page.locator("input[name=username]").fill(username);
  await page.locator("input[name=password]").fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(/\/login\?/);
}
