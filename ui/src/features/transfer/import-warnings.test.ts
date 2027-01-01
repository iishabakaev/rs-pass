import { setupI18n } from "@lingui/core";
import { expect, it } from "vitest";
import { warningMessage } from "./import-warnings";

const i18n = setupI18n({ locale: "en", messages: { en: {} } });

it("interpolates the detail into the message for a known code", () => {
  const warning = {
    item: "Bank",
    code: "linked_field_skipped",
    detail: "PIN",
    message: 'linked field "PIN" skipped',
  };
  expect(warningMessage(i18n, warning)).toBe("Linked field “PIN” skipped.");
});

it("falls back to the backend message for an unknown code", () => {
  const warning = { item: "Bank", code: "from_a_newer_core", detail: null, message: "as is" };
  expect(warningMessage(i18n, warning)).toBe("as is");
});
