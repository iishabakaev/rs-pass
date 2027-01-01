import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { CustomField, ItemDetail } from "@/lib/backend";
import { createQueryClient } from "@/lib/query-client";
import { ItemFields } from "./ItemFields";

afterEach(cleanup);

const item: ItemDetail = {
  revision: "initial",
  id: "note-with-custom-otp",
  vault_id: "vault",
  kind: "note",
  title: "Note",
  tags: [],
  favorite: false,
  notes: "",
  fields: {},
  secrets: [],
  custom: [
    {
      id: "stable",
      label: "Counter OTP",
      kind: "totp",
      section: null,
      value: null,
      hotp: { id: "stable" },
    },
    {
      id: "legacy",
      label: "Legacy OTP",
      kind: "totp",
      section: null,
      value: null,
      hotp: { label: "Legacy OTP" },
    },
    { id: "time", label: "Time OTP", kind: "totp", section: null, value: null },
    { id: "hidden", label: "Hidden", kind: "hidden", section: null, value: null },
  ],
  passkeys: [],
  hide_while_locked: false,
  created: "2026-11-01T00:00:00Z",
  modified: "2026-11-01T00:00:00Z",
  trashed_at: null,
};

it.each([true, false])("renders custom HOTP controls on any item with editable=%s", (editable) => {
  const renderCustomHotp = vi.fn((field: CustomField, _editable: boolean) => (
    <button type="button">Consume {field.label}</button>
  ));
  render(
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={createQueryClient()}>
        <ItemFields item={item} editable={editable} renderCustomHotp={renderCustomHotp} />
      </QueryClientProvider>
    </I18nProvider>,
  );
  expect(renderCustomHotp.mock.calls).toEqual([
    [item.custom[0], editable],
    [item.custom[1], editable],
  ]);
  expect(screen.getByRole("button", { name: "Consume Counter OTP" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Consume Legacy OTP" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Copy Counter OTP" })).toBeNull();
  expect(screen.getByRole("button", { name: "Copy Time OTP" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Reveal Hidden" })).toBeTruthy();
});
