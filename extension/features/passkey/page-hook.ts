/**
 * Page world: routes `navigator.credentials.create/get` for `publicKey` to rs-pass; everything
 * else, and every "not handled" outcome, goes to the browser's own implementation.
 */
import { buildCredential } from "./page-credential";
import type { PageOp } from "./page-messages";
import type { PageOutcome } from "./page-transport";
import { optionsToJson } from "./webauthn-json";

type Json = Record<string, unknown>;
type CredentialCall = (
  this: CredentialsContainer,
  ...args: unknown[]
) => Promise<Credential | null>;

/** What the hook needs from the channel; `PageTransport` in the page, a fake in tests. */
export interface Transport {
  readonly ready: boolean;
  request(
    op: PageOp,
    options: Json,
    signal?: AbortSignal | null,
    conditional?: boolean,
  ): Promise<PageOutcome>;
}

const SIGNATURE_ALGORITHMS = new Set([-7, -8, -19]);

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null;

/** Requests rs-pass can serve: modal, platform-capable, with a supported signature algorithm. */
export function handles(op: PageOp, options: unknown): options is Json & { publicKey: Json } {
  if (!isObject(options) || !isObject(options.publicKey)) return false;
  if (options.mediation === "silent" || (op === "create" && options.mediation === "conditional"))
    return false;
  if (isObject(options.signal) && options.signal.aborted === true) return false;
  if (op === "get") return true;
  const pk = options.publicKey;
  const selection = isObject(pk.authenticatorSelection) ? pk.authenticatorSelection : {};
  if (selection.authenticatorAttachment === "cross-platform") return false;
  const params = Array.isArray(pk.pubKeyCredParams) ? pk.pubKeyCredParams : [];
  return (
    params.length === 0 ||
    params.some((p) => isObject(p) && typeof p.alg === "number" && SIGNATURE_ALGORITHMS.has(p.alg))
  );
}

async function viaRsPass(
  transport: Transport,
  op: PageOp,
  options: Json & { publicKey: Json },
): Promise<Credential | null | undefined> {
  let json: Json;
  try {
    json = optionsToJson(options.publicKey);
  } catch {
    return undefined;
  }
  const signal = options.signal instanceof AbortSignal ? options.signal : null;
  const outcome = await transport.request(op, json, signal, options.mediation === "conditional");
  switch (outcome.kind) {
    case "fallback":
      return undefined;
    case "aborted":
      throw outcome.reason ?? new DOMException("The operation was aborted.", "AbortError");
    case "error":
      throw new DOMException("The operation was not allowed.", outcome.name);
    case "credential":
      try {
        return buildCredential(outcome.credential);
      } catch {
        throw new DOMException("The operation failed.", "NotAllowedError");
      }
  }
}

/** Leave the browser's native conditional provider available. The winner cancels the other request. */
async function conditionalGet(
  original: CredentialCall,
  receiver: CredentialsContainer,
  options: Json & { publicKey: Json },
  transport: Transport,
): Promise<Credential | null> {
  const controller = new AbortController();
  const caller = options.signal instanceof AbortSignal ? options.signal : null;
  const abort = () => controller.abort(caller?.reason);
  caller?.addEventListener("abort", abort, { once: true });
  try {
    const request = { ...options, signal: controller.signal };
    const native = Promise.resolve(original.call(receiver, request));
    const extension = viaRsPass(transport, "get", request).then(
      (credential) => credential ?? native,
    );
    return await Promise.race([native, extension]);
  } finally {
    caller?.removeEventListener("abort", abort);
    controller.abort();
  }
}

function wrap(op: PageOp, original: CredentialCall, transport: Transport): CredentialCall {
  const named = {
    // Rest args keep `length` 0, like the native methods.
    async [op](this: CredentialsContainer, ...args: unknown[]): Promise<Credential | null> {
      const options = args[0];
      if (transport.ready && handles(op, options)) {
        if (options.mediation === "conditional")
          return conditionalGet(original, this, options, transport);
        const credential = await viaRsPass(transport, op, options);
        if (credential !== undefined) return credential;
      }
      return Reflect.apply(original, this, args);
    },
  };
  return named[op] as CredentialCall;
}

/** Replaces `create`/`get` on `CredentialsContainer.prototype`; no-op without WebAuthn. */
export function installPasskeyHook(win: Window, transport: Transport): boolean {
  const container = win.navigator.credentials as CredentialsContainer | undefined;
  if (!container || typeof (win as unknown as Json).PublicKeyCredential !== "function") {
    return false;
  }
  const proto = Object.getPrototypeOf(container) as Record<PageOp, CredentialCall>;
  for (const op of ["create", "get"] as const) {
    const desc = Object.getOwnPropertyDescriptor(proto, op);
    if (typeof desc?.value !== "function") continue;
    Object.defineProperty(proto, op, { ...desc, value: wrap(op, desc.value, transport) });
  }
  return true;
}
