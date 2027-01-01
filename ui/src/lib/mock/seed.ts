import type { ItemInput, PasskeySummary } from "../backend";
import { applyInput } from "./items";
import type { ItemContent } from "./state";

const base = { tags: [], favorite: false, notes: "", fields: {}, secrets: {}, custom: [] };

/** `localStorage` key: while set, a new mock vault starts empty (e2e; or `VITE_MOCK_EMPTY`). */
const MOCK_EMPTY_KEY = "rs-pass:mock-empty";

/** Whether a new mock vault gets the demo items. */
export function mockSeeded(): boolean {
  let empty: string | null = null;
  try {
    empty = globalThis.localStorage?.getItem(MOCK_EMPTY_KEY) ?? null;
  } catch {
    // Storage blocked: fall through to the env flag.
  }
  return empty === null && !import.meta.env.VITE_MOCK_EMPTY;
}

/** Demo vault content for browser development. Fake values only. */
const SEED_ITEMS: ItemInput[] = [
  {
    ...base,
    kind: "login",
    title: "GitHub",
    tags: ["dev", "work"],
    favorite: true,
    fields: { urls: ["https://github.com"], username: "octo-dev" },
    secrets: { password: "correct-Horse-battery-9", totp: "JBSWY3DPEHPK3PXP" },
    custom: [
      { label: "Recovery email", kind: "email", section: null, value: "dev@example.com" },
      { label: "Recovery code", kind: "hidden", section: null, value: "a1b2-c3d4-e5f6" },
    ],
  },
  {
    ...base,
    kind: "login",
    title: "Example Mail",
    tags: ["personal"],
    fields: { urls: ["https://mail.example.com"], username: "me@example.com" },
    secrets: { password: "hunter2" },
  },
  {
    ...base,
    kind: "card",
    title: "Travel card",
    tags: ["finance"],
    fields: { holder: "Alex Doe", brand: "Visa", expiry: "04/2029" },
    secrets: { number: "4111111111111111", cvv: "123", pin: "0000" },
  },
  {
    ...base,
    kind: "identity",
    title: "Alex Doe",
    fields: {
      first_name: "Alex",
      last_name: "Doe",
      email: "alex@example.com",
      phone: "+1 555 0100",
      city: "Springfield",
      country: "US",
    },
  },
  {
    ...base,
    kind: "note",
    title: "Wi-Fi at home",
    tags: ["personal"],
    notes: "Network **home-5g**. Router admin at 192.168.1.1.",
  },
  {
    ...base,
    kind: "totp",
    title: "AWS root MFA",
    tags: ["work"],
    fields: { issuer: "AWS", account: "root@example.com" },
    secrets: { uri: "otpauth://totp/AWS:root@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" },
  },
  {
    ...base,
    kind: "ssh_key",
    title: "Deploy key",
    tags: ["dev"],
    fields: {
      algorithm: "ed25519",
      public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyKey deploy@example",
      fingerprint: "SHA256:exampleFingerprintOnly0000000000000000000",
      hosts: ["git.example.com"],
    },
    secrets: {
      private_key:
        "-----BEGIN OPENSSH PRIVATE KEY-----\nexample\n-----END OPENSSH PRIVATE KEY-----",
    },
  },
  {
    ...base,
    kind: "age_key",
    title: "sops key",
    tags: ["dev"],
    fields: { recipient: "age1exampleexampleexampleexampleexampleexampleexampleexample00" },
    secrets: { identity: "AGE-SECRET-KEY-1EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE" },
  },
  {
    ...base,
    kind: "openbao_credential",
    title: "OpenBao staging",
    tags: ["dev", "work"],
    fields: { address: "https://bao.example.com:8200", namespace: "staging" },
    secrets: { token: "s.exampleTokenOnly" },
  },
];

/** `localStorage` key (e2e, browser dev): number of generated logins seeded after the demo
 * items, for list performance checks. */
export const MOCK_EXTRA_ITEMS_KEY = "rs-pass:mock-extra-items";

/** Demo items plus `localStorage[MOCK_EXTRA_ITEMS_KEY]` generated logins. */
export function seedItems(): ItemInput[] {
  let extra = 0;
  try {
    extra = Number(globalThis.localStorage?.getItem(MOCK_EXTRA_ITEMS_KEY) ?? 0) || 0;
  } catch {
    // Storage blocked: demo items only.
  }
  const generated = Array.from({ length: extra }, (_, i): ItemInput => {
    const n = String(i + 1).padStart(5, "0");
    return {
      ...base,
      kind: "login",
      title: `Site ${n}`,
      fields: { urls: [`https://site${n}.example.com`], username: `user${n}` },
      secrets: { password: `password-${n}` },
    };
  });
  return [...SEED_ITEMS, ...generated];
}

/** Demo passkeys by item title (fake credential ids). */
const SEED_PASSKEYS: Record<string, PasskeySummary[]> = {
  GitHub: [
    {
      credential_id: "Z2l0aHViLWRlbW8tcGFzc2tleQ",
      rp_id: "github.com",
      user_name: "octo-dev",
      user_display_name: "Octo Dev",
      created: "2026-03-14T09:30:00Z",
      discoverable: true,
    },
  ],
};

/** `seedItems` as stored, with the demo passkeys. */
export function seedContents(): ItemContent[] {
  return seedItems().map((input) => ({
    ...applyInput(input),
    passkeys: SEED_PASSKEYS[input.title] ?? [],
  }));
}
