import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeAll, expect, it } from "vitest";
import { backend } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { JoinDirectFlow } from "./JoinDirectFlow";

beforeAll(async () => {
  await backend.vaultCreate("correct horse battery");
});
afterEach(cleanup);

it("pairs a further vault into the unlocked account without the password", async () => {
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <JoinDirectFlow mode="account" />
      </QueryClientProvider>
    </I18nProvider>,
  );
  fireEvent.change(screen.getByLabelText("Pairing offer"), {
    target: { value: `rspair1-${"q".repeat(60)}` },
  });
  fireEvent.click(screen.getByRole("button", { name: "Connect" }));
  fireEvent.click(await screen.findByRole("button", { name: "Same code" }));
  expect(await screen.findByText("Joined Family")).toBeTruthy();
  expect(screen.queryByLabelText("Master password")).toBeNull();
  expect((await backend.vaultList()).map((v) => v.name)).toContain("Family");
});
