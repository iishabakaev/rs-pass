/**
 * WebAuthn binary ↔ JSON (WebAuthn L3 `*JSON` forms: every BufferSource is base64url without
 * padding). Runs in the page world too: no extension APIs here.
 */

type Json = Record<string, unknown>;

const MAX_DEPTH = 16;

const isArrayBuffer = (v: unknown): v is ArrayBuffer =>
  Object.prototype.toString.call(v) === "[object ArrayBuffer]";

/** `ArrayBuffer` or any view; realm-independent (iframes have their own constructors). */
const isBufferSource = (v: unknown): v is ArrayBuffer | ArrayBufferView =>
  ArrayBuffer.isView(v) || isArrayBuffer(v);

const bytesOf = (v: ArrayBuffer | ArrayBufferView): Uint8Array =>
  ArrayBuffer.isView(v) ? new Uint8Array(v.buffer, v.byteOffset, v.byteLength) : new Uint8Array(v);

export function toBase64url(v: ArrayBuffer | ArrayBufferView): string {
  let bin = "";
  for (const b of bytesOf(v)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Throws `TypeError` on anything that is not base64url. */
export function fromBase64url(s: string): ArrayBuffer {
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(s)) throw new TypeError("not base64url");
  const bin = atob(s.replace(/=+$/, "").replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function walk(v: unknown, depth: number): unknown {
  if (depth > MAX_DEPTH) throw new TypeError("options nested too deep");
  if (isBufferSource(v)) return toBase64url(v);
  if (Array.isArray(v)) return v.map((x) => walk(x, depth + 1) ?? null);
  if (typeof v === "object" && v !== null) {
    const out: Json = {};
    for (const [k, x] of Object.entries(v)) {
      const w = walk(x, depth + 1);
      if (w !== undefined) out[k] = w;
    }
    return out;
  }
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "string" || typeof v === "boolean") return v;
  return undefined; // functions, symbols, bigint, undefined
}

/**
 * `PublicKeyCredentialCreationOptions` / `RequestOptions` → their L3 JSON form. Generic walk, so
 * `challenge`, `user.id`, credential descriptor ids and binary extension inputs (prf, largeBlob)
 * all become base64url.
 */
export function optionsToJson(options: object): Json {
  return walk(options, 0) as Json;
}
