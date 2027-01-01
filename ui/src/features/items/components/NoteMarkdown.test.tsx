import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { NoteMarkdown } from "./NoteMarkdown";

afterEach(cleanup);

const show = (body: string) =>
  render(
    <I18nProvider i18n={i18n}>
      <NoteMarkdown itemId="id" body={body} />
    </I18nProvider>,
  );

describe("note Markdown", () => {
  it("renders Markdown without raw HTML or remote images", () => {
    const { container } = show(
      "# Wifi\n\n- **guest**\n\n<script>alert(1)</script><b>raw</b>\n\n![tracker](https://evil.example/p.png)",
    );
    expect(screen.getByRole("heading", { name: "Wifi" })).toBeTruthy();
    expect(container.querySelector("strong")?.textContent).toBe("guest");
    expect(container.querySelector("script, b, img")).toBeNull();
    expect(screen.getByText("tracker")).toBeTruthy();
  });

  it("keeps web and mail links only", () => {
    const { container } = show("[ok](https://example.com) [bad](javascript:alert(1)) a@b.example");
    const hrefs = [...container.querySelectorAll("a")].map((a) => a.getAttribute("href"));
    expect(hrefs).toEqual(["https://example.com", "mailto:a@b.example"]);
  });
});
