import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { buildCredential } from "./page-credential";
import { fromBase64url } from "./webauthn-json";

/** Stand-ins for the browser classes: native getters throw on foreign objects. */
function brandChecked(name: string, fields: string[]) {
  const C = class {};
  for (const f of fields) {
    Object.defineProperty(C.prototype, f, {
      get() {
        throw new TypeError("Illegal invocation");
      },
    });
  }
  Object.defineProperty(C.prototype, Symbol.toStringTag, { value: name });
  return C;
}

const NAMES = [
  "PublicKeyCredential",
  "AuthenticatorAttestationResponse",
  "AuthenticatorAssertionResponse",
] as const;
const g = globalThis as Record<string, unknown>;

const registration = {
  id: "AQID",
  rawId: "AQID",
  type: "public-key",
  response: {
    clientDataJSON: "eyJ9",
    attestationObject: "o2Nm",
    authenticatorData: "SZYN",
    publicKey: "MFkw",
    publicKeyAlgorithm: -7,
    transports: ["internal", "hybrid"],
  },
  clientExtensionResults: { credProps: { rk: true } },
};

const assertion = {
  id: "AQID",
  rawId: "AQID",
  type: "public-key",
  response: { clientDataJSON: "eyJ9", authenticatorData: "SZYN", signature: "MEUC" },
};

const bytesOf = (b: unknown) => [...new Uint8Array(b as ArrayBuffer)];

describe("buildCredential", () => {
  beforeEach(() => {
    g.PublicKeyCredential = brandChecked("PublicKeyCredential", ["id", "rawId", "response"]);
    g.AuthenticatorAttestationResponse = brandChecked("AuthenticatorAttestationResponse", [
      "clientDataJSON",
      "attestationObject",
    ]);
    g.AuthenticatorAssertionResponse = brandChecked("AuthenticatorAssertionResponse", [
      "clientDataJSON",
      "signature",
    ]);
  });
  afterEach(() => {
    for (const n of NAMES) delete g[n];
  });

  it("builds a registration credential on the real prototypes", () => {
    const cred = buildCredential(registration);
    expect(cred).toBeInstanceOf(g.PublicKeyCredential as typeof PublicKeyCredential);
    expect(Object.prototype.toString.call(cred)).toBe("[object PublicKeyCredential]");
    expect(cred.id).toBe("AQID");
    expect(cred.type).toBe("public-key");
    expect(cred.authenticatorAttachment).toBe("platform");
    expect(bytesOf(cred.rawId)).toEqual([1, 2, 3]);
    const r = cred.response as AuthenticatorAttestationResponse;
    expect(r).toBeInstanceOf(g.AuthenticatorAttestationResponse as typeof Function);
    expect(bytesOf(r.clientDataJSON)).toEqual(bytesOf(fromBase64url("eyJ9")));
    expect(bytesOf(r.attestationObject)).toEqual(bytesOf(fromBase64url("o2Nm")));
    expect(r.getTransports()).toEqual(["internal", "hybrid"]);
    expect(r.getPublicKeyAlgorithm()).toBe(-7);
    expect(bytesOf(r.getPublicKey())).toEqual(bytesOf(fromBase64url("MFkw")));
    expect(bytesOf(r.getAuthenticatorData())).toEqual(bytesOf(fromBase64url("SZYN")));
    expect(cred.getClientExtensionResults()).toEqual({ credProps: { rk: true } });
  });

  it("toJSON is the L3 RegistrationResponseJSON", () => {
    expect(JSON.parse(JSON.stringify(buildCredential(registration)))).toEqual({
      ...registration,
      authenticatorAttachment: "platform",
    });
  });

  it("builds an assertion; userHandle is null when absent", () => {
    const cred = buildCredential(assertion);
    const r = cred.response as AuthenticatorAssertionResponse;
    expect(r).toBeInstanceOf(g.AuthenticatorAssertionResponse as typeof Function);
    expect(bytesOf(r.signature)).toEqual(bytesOf(fromBase64url("MEUC")));
    expect(r.userHandle).toBeNull();
    const withHandle = buildCredential({
      ...assertion,
      response: { ...assertion.response, userHandle: "AQ" },
    });
    expect(bytesOf((withHandle.response as AuthenticatorAssertionResponse).userHandle)).toEqual([
      1,
    ]);
    expect(cred.toJSON()).toMatchObject({
      clientExtensionResults: {},
      authenticatorAttachment: "platform",
    });
  });

  it("lets the page replace methods but not attributes, like a native credential", () => {
    const cred = buildCredential(assertion);
    const toJSON = cred.toJSON.bind(cred);
    cred.toJSON = toJSON;
    expect(cred.toJSON).toBe(toJSON);
    expect(() => {
      (cred as { id: string }).id = "x";
    }).toThrow(TypeError);
  });

  it("rejects malformed JSON", () => {
    expect(() => buildCredential({ id: 1, response: {} })).toThrow(TypeError);
    expect(() => buildCredential({ ...assertion, response: { clientDataJSON: "eyJ9" } })).toThrow(
      TypeError,
    );
    expect(() => buildCredential({ ...assertion, rawId: "a+b" })).toThrow(TypeError);
  });

  it("works without the WebAuthn globals", () => {
    for (const n of NAMES) delete g[n];
    expect(buildCredential(assertion).id).toBe("AQID");
  });
});
