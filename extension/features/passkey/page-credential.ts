/**
 * Builds a `PublicKeyCredential`-like object in the page world from the desktop's
 * `RegistrationResponseJSON` / `AuthenticationResponseJSON`.
 *
 * Objects inherit the real prototypes (so `instanceof` and `Symbol.toStringTag` hold) and shadow
 * the native, brand-checked getters and methods with own properties.
 */
import { fromBase64url } from "./webauthn-json";

type Json = Record<string, unknown>;

const ATTACHMENT = "platform";

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null;

function protoOf(name: string): object {
  const ctor = (globalThis as Json)[name];
  return typeof ctor === "function" && isObject(ctor.prototype) ? ctor.prototype : Object.prototype;
}

function requiredBuffer(v: unknown, field: string): ArrayBuffer {
  if (typeof v !== "string") throw new TypeError(`credential JSON lacks ${field}`);
  return fromBase64url(v);
}

const optionalBuffer = (v: unknown): ArrayBuffer | null =>
  typeof v === "string" ? fromBase64url(v) : null;

/** Attributes read-only as on native objects; methods writable, as sites replace them
 * (GitHub assigns `credential.toJSON`; a read-only one threw and failed the sign-in). */
function withOwn<T extends object>(proto: object, props: Json): T {
  const obj = Object.create(proto) as T;
  for (const [key, value] of Object.entries(props)) {
    const method = typeof value === "function";
    Object.defineProperty(obj, key, {
      value,
      enumerable: true,
      writable: method,
      configurable: method,
    });
  }
  return obj;
}

function attestationResponse(r: Json): AuthenticatorAttestationResponse {
  const transports = Array.isArray(r.transports) ? r.transports.map(String) : ["internal"];
  const authenticatorData = requiredBuffer(r.authenticatorData, "authenticatorData");
  const publicKey = optionalBuffer(r.publicKey);
  const algorithm = typeof r.publicKeyAlgorithm === "number" ? r.publicKeyAlgorithm : -7;
  return withOwn(protoOf("AuthenticatorAttestationResponse"), {
    clientDataJSON: requiredBuffer(r.clientDataJSON, "clientDataJSON"),
    attestationObject: requiredBuffer(r.attestationObject, "attestationObject"),
    getTransports: () => [...transports],
    getAuthenticatorData: () => authenticatorData,
    getPublicKey: () => publicKey,
    getPublicKeyAlgorithm: () => algorithm,
  });
}

function assertionResponse(r: Json): AuthenticatorAssertionResponse {
  return withOwn(protoOf("AuthenticatorAssertionResponse"), {
    clientDataJSON: requiredBuffer(r.clientDataJSON, "clientDataJSON"),
    authenticatorData: requiredBuffer(r.authenticatorData, "authenticatorData"),
    signature: requiredBuffer(r.signature, "signature"),
    userHandle: optionalBuffer(r.userHandle),
  });
}

/** Throws `TypeError` on malformed JSON; the caller rejects the page's promise then. */
export function buildCredential(json: Json): PublicKeyCredential {
  const r = json.response;
  if (typeof json.id !== "string" || !isObject(r)) throw new TypeError("malformed credential");
  const response =
    typeof r.attestationObject === "string" ? attestationResponse(r) : assertionResponse(r);
  const extensions: Json = isObject(json.clientExtensionResults) ? json.clientExtensionResults : {};
  const asJson: Json = {
    ...json,
    rawId: json.rawId ?? json.id,
    type: "public-key",
    authenticatorAttachment: ATTACHMENT,
    clientExtensionResults: extensions,
  };
  return withOwn(protoOf("PublicKeyCredential"), {
    id: json.id,
    rawId: requiredBuffer(asJson.rawId, "rawId"),
    type: "public-key",
    authenticatorAttachment: ATTACHMENT,
    response,
    getClientExtensionResults: () => structuredClone(extensions),
    toJSON: () => structuredClone(asJson),
  });
}
