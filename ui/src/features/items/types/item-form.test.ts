import { describe, expect, it } from "vitest";
import type { ItemDetail } from "@/lib/backend";
import { detailToFormValues, detailToInput, formValuesToInput, itemFormSchema } from "./item-form";

const detail: ItemDetail = {
  revision: "initial",
  vault_id: "v1",
  id: "1",
  kind: "login",
  title: "GitHub",
  tags: ["dev", "work"],
  favorite: false,
  hide_while_locked: false,
  notes: "",
  fields: {
    username: "octo",
    urls: ["https://github.com", "https://gist.github.com"],
    url_rules: ["domain", "exact"],
  },
  secrets: ["password"],
  custom: [
    { id: "a", label: "Email", kind: "email", section: null, value: "me@example.com" },
    { id: "b", label: "Code", kind: "hidden", section: "Recovery", value: null },
  ],
  passkeys: [],
  created: "2026-01-01T00:00:00Z",
  modified: "2026-01-01T00:00:00Z",
  trashed_at: null,
};

describe("item form mapping", () => {
  it("builds valid form values without secret values", () => {
    const values = detailToFormValues(detail);
    expect(itemFormSchema.safeParse(values).success).toBe(true);
    expect(values.secrets).toEqual({});
    expect(values.fields.urls).toBe("https://github.com\nhttps://gist.github.com");
    expect(values.custom[1]).toMatchObject({ masked: true, value: "" });
  });

  it("omits untouched secrets so the backend keeps them", () => {
    const input = detailToInput(detail, { favorite: true });
    expect(input.favorite).toBe(true);
    expect(input.secrets).toEqual({});
    expect(input.custom[1]).not.toHaveProperty("value");
    expect(input.custom[0]?.value).toBe("me@example.com");
    expect(input.fields.urls).toEqual(["https://github.com", "https://gist.github.com"]);
    expect(input.fields.url_rules).toEqual(["domain", "exact"]);
  });

  it("sends new secrets, splits lists and drops empty fields", () => {
    const values = {
      ...detailToFormValues(detail),
      tags: "a, b,,",
      fields: { username: "", urls: "x.com\n \ny.com", url_rules: "host\nexact\n" },
      secrets: { password: "new", totp: "" },
    };
    expect(formValuesToInput("login", values)).toMatchObject({
      tags: ["a", "b"],
      // Empty rows go with their rule; a row without one gets the vault default.
      fields: { urls: ["x.com", "y.com"], url_rules: ["host", ""] },
      secrets: { password: "new" },
    });
  });

  it("rejects an empty title and unlabeled custom field", () => {
    const values = detailToFormValues(detail);
    expect(itemFormSchema.safeParse({ ...values, title: " " }).success).toBe(false);
    const custom = [{ ...values.custom[0], label: "" }];
    expect(itemFormSchema.safeParse({ ...values, custom }).success).toBe(false);
  });
});
