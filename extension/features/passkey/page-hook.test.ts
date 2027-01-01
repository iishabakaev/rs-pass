import { describe, expect, it, vi } from "vitest";
import { handles, installPasskeyHook, type Transport } from "./page-hook";
import type { PageOutcome } from "./page-transport";

const credential = {
  id: "AQID",
  response: { clientDataJSON: "eyJ9", authenticatorData: "SZYN", signature: "MEUC" },
};
const publicKey = { challenge: new Uint8Array([1]), rpId: "bank.test" };

/** A fake window whose `navigator.credentials` prototype gets wrapped. */
function setup(outcome: PageOutcome) {
  const original = vi.fn(async () => "browser" as unknown as Credential);
  class Container {}
  Object.defineProperty(Container.prototype, "get", {
    value: original,
    writable: true,
    configurable: true,
  });
  Object.defineProperty(Container.prototype, "create", {
    value: original,
    writable: true,
    configurable: true,
  });
  const container = new Container() as CredentialsContainer;
  const win = { navigator: { credentials: container }, PublicKeyCredential: class {} };
  const transport: Transport = { ready: true, request: vi.fn(async () => outcome) };
  expect(installPasskeyHook(win as unknown as Window, transport)).toBe(true);
  return { container, original, transport };
}

describe("installPasskeyHook", () => {
  it("serves publicKey requests from rs-pass", async () => {
    const s = setup({ kind: "credential", credential });
    const cred = await s.container.get({ publicKey });
    expect(s.transport.request).toHaveBeenCalledWith(
      "get",
      { challenge: "AQ", rpId: "bank.test" },
      null,
      false,
    );
    expect(cred?.id).toBe("AQID");
    expect(s.original).not.toHaveBeenCalled();
    expect(s.container.get.length).toBe(0);
  });

  it("hands everything else to the browser with the original arguments", async () => {
    const s = setup({ kind: "fallback" });
    expect(await s.container.get({ password: true } as CredentialRequestOptions)).toBe("browser");
    expect(s.transport.request).not.toHaveBeenCalled();
    const opts = { publicKey };
    expect(await s.container.get(opts)).toBe("browser");
    expect(s.transport.request).toHaveBeenCalledTimes(1);
    expect(s.original).toHaveBeenLastCalledWith(opts);
    expect(s.original.mock.contexts.at(-1)).toBe(s.container);
  });

  it("races native conditional credentials, cancels the loser and never starts a second browser request", async () => {
    const options = { mediation: "conditional" as const, publicKey };
    const native = setup({ kind: "fallback" });
    expect(await native.container.get(options)).toBe("browser");
    expect(native.original).toHaveBeenCalledTimes(1);
    expect(native.transport.request).toHaveBeenCalledWith(
      "get",
      expect.anything(),
      expect.objectContaining({ aborted: true }),
      true,
    );

    const extension = setup({ kind: "credential", credential });
    extension.original.mockImplementation(() => new Promise(() => {}));
    expect((await extension.container.get(options))?.id).toBe("AQID");
    expect(extension.original).toHaveBeenCalledWith(
      expect.objectContaining({ signal: expect.objectContaining({ aborted: true }) }),
    );
  });

  it("maps rs-pass errors to DOMExceptions", async () => {
    const s = setup({ kind: "error", name: "InvalidStateError" });
    await expect(
      s.container.create({ publicKey: {} as PublicKeyCredentialCreationOptions }),
    ).rejects.toMatchObject({
      name: "InvalidStateError",
    });
    const bad = setup({ kind: "credential", credential: { id: "x" } });
    await expect(bad.container.get({ publicKey })).rejects.toMatchObject({
      name: "NotAllowedError",
    });
  });

  it("is a no-op without WebAuthn", () => {
    const transport: Transport = { ready: true, request: vi.fn() };
    expect(installPasskeyHook({ navigator: {} } as unknown as Window, transport)).toBe(false);
  });
});

describe("handles", () => {
  it("skips requests rs-pass cannot serve", () => {
    for (const alg of [-8, -19]) {
      expect(
        handles("create", { publicKey: { pubKeyCredParams: [{ type: "public-key", alg }] } }),
      ).toBe(true);
    }
    expect(handles("create", { publicKey: { pubKeyCredParams: [{ alg: -257 }] } })).toBe(false);
    expect(
      handles("create", { publicKey: { pubKeyCredParams: [{ alg: -257 }, { alg: -7 }] } }),
    ).toBe(true);
    expect(
      handles("create", {
        publicKey: { authenticatorSelection: { authenticatorAttachment: "cross-platform" } },
      }),
    ).toBe(false);
    expect(handles("get", { publicKey: {}, signal: { aborted: true } })).toBe(false);
    expect(handles("get", { publicKey: {}, mediation: "silent" })).toBe(false);
    expect(handles("get", undefined)).toBe(false);
  });
});
