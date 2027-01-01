import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it } from "vitest";
import { createQueryClient } from "@/lib/query-client";
import license from "../../../../../LICENSE?raw";
import keepass from "../../../../../vendor/keepass/LICENSE?raw";
import zxcvbn from "../../../../../vendor/zxcvbn/LICENSE?raw";
import { AboutSettings } from "./AboutSettings";

afterEach(cleanup);

it("shows complete offline licenses and the source archive for the installed prerelease", () => {
  const client = createQueryClient();
  client.setQueryData(["settings", "diagnostic-report"], { version: "2.3.4-rc.7", text: "" });
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={client}>
        <AboutSettings />
      </QueryClientProvider>
    </I18nProvider>,
  );
  const summary = screen.getByText("Third-party notices");
  fireEvent.click(summary);
  const text = summary.closest("details")?.textContent?.replaceAll("\r\n", "\n");
  expect(text).toContain(
    "https://github.com/iishabakaev/rs-pass/releases/download/v2.3.4-rc.7/source.tar.gz",
  );
  for (const original of [keepass, zxcvbn, license]) {
    expect(text).toContain(original.replaceAll("\r\n", "\n").trimEnd());
  }
  expect(text).not.toContain("{version}");
});
