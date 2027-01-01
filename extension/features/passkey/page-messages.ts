import { isRequestId } from "@/lib/request-id";

/**
 * Page world ↔ isolated content script messages (`window.postMessage`). The channel id only
 * routes: the page can read it from posted messages, so the isolated side treats every request
 * as page input. No extension APIs here (bundled into the page world too).
 */

type Json = Record<string, unknown>;

/** `document` CustomEvents of the start-up handshake; detail = channel id (string). */
export const CHANNEL_EVENT = "rs-pass:passkey-channel";
export const HELLO_EVENT = "rs-pass:passkey-hello";

const FROM_PAGE = "rs-pass-passkey-page";
const FROM_EXT = "rs-pass-passkey-ext";

export type PageOp = "create" | "get";

/** DOMException names the page world may throw on behalf of rs-pass. */
type PasskeyErrorName = "NotAllowedError" | "InvalidStateError";

export type Outcome =
  | { kind: "credential"; credential: Json }
  | { kind: "fallback" }
  | { kind: "error"; name: PasskeyErrorName };

export type PageRequest =
  | {
      from: typeof FROM_PAGE;
      channel: string;
      id: string;
      op: PageOp;
      options: Json;
      conditional?: true;
    }
  | { from: typeof FROM_PAGE; channel: string; id: string; op: "abort" };

export type ExtReply =
  | { from: typeof FROM_EXT; channel: string; id: string; ack: true }
  | { from: typeof FROM_EXT; channel: string; id: string; outcome: Outcome };

const isObject = (v: unknown): v is Json =>
  typeof v === "object" && v !== null && !Array.isArray(v);

export function pageRequest(
  channel: string,
  id: string,
  op: PageOp,
  options: Json,
  conditional = false,
): PageRequest {
  return {
    from: FROM_PAGE,
    channel,
    id,
    op,
    options,
    ...(conditional && op === "get" ? { conditional: true } : {}),
  };
}

export function pageAbort(channel: string, id: string): PageRequest {
  return { from: FROM_PAGE, channel, id, op: "abort" };
}

export const extAck = (channel: string, id: string): ExtReply => ({
  from: FROM_EXT,
  channel,
  id,
  ack: true,
});

export const extOutcome = (channel: string, id: string, outcome: Outcome): ExtReply => ({
  from: FROM_EXT,
  channel,
  id,
  outcome,
});

/** Plain-JSON copy of page data (drops getters, cycles throw); `null` if not an object. */
function jsonCopy(v: unknown): Json | null {
  if (!isObject(v)) return null;
  try {
    const copy: unknown = JSON.parse(JSON.stringify(v));
    return isObject(copy) ? copy : null;
  } catch {
    return null;
  }
}

/** Isolated side: shape check only; `options` content is validated again by the background. */
export function parsePageRequest(data: unknown, channel: string): PageRequest | null {
  if (!isObject(data) || data.from !== FROM_PAGE || data.channel !== channel) return null;
  if (!isRequestId(data.id)) return null;
  if (data.op === "abort") return pageAbort(channel, data.id);
  const options = jsonCopy(data.options);
  if ((data.op !== "create" && data.op !== "get") || !options) return null;
  return pageRequest(channel, data.id, data.op, options, data.conditional === true);
}

function parseOutcome(v: unknown): Outcome | null {
  if (!isObject(v)) return null;
  if (v.kind === "fallback") return { kind: "fallback" };
  if (v.kind === "credential" && isObject(v.credential)) {
    return { kind: "credential", credential: v.credential };
  }
  if (v.kind === "error" && (v.name === "NotAllowedError" || v.name === "InvalidStateError")) {
    return { kind: "error", name: v.name };
  }
  return null;
}

/** Page side. */
export function parseExtReply(data: unknown, channel: string): ExtReply | null {
  if (!isObject(data) || data.from !== FROM_EXT || data.channel !== channel) return null;
  if (typeof data.id !== "string") return null;
  if (data.ack === true) return extAck(channel, data.id);
  const outcome = parseOutcome(data.outcome);
  return outcome ? extOutcome(channel, data.id, outcome) : null;
}
