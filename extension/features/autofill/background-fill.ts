import type { FillField, FillProbe, TabFillMessage, TabFillReply } from "@/lib/bridge/internal";
import { findFillTarget, type LoginFields } from "@/lib/forms/detect";
import { fillLogin } from "@/lib/forms/fill";
import { randomId } from "@/lib/request-id";

const NONE: TabFillReply = { filled: false, totpWanted: false };
const pages = new WeakMap<Document, { url: string; key: string }>();
const selections = new WeakMap<
  Document,
  {
    ticket: string;
    id?: string;
    role?: FillField;
    url: string;
    fields: LoginFields;
    scan: () => LoginFields | null;
  }
>();

function current(doc: Document, url: string) {
  const view = doc.defaultView;
  return !!view && view.location.href === url && new URL(url).origin === view.origin && !doc.hidden;
}

function fieldsFor(doc: Document, role?: FillField): LoginFields | null {
  if (!role) return findFillTarget(doc);
  const el =
    doc.activeElement instanceof HTMLInputElement ? doc.activeElement : findFillTarget(doc)?.[role];
  return el ? { username: null, password: null, totp: null, [role]: el } : null;
}

export function sameFields(a: LoginFields, b: LoginFields | null): boolean {
  return (
    !!b &&
    (["username", "password", "totp"] as const).every((role) => {
      const el = a[role];
      return el === b[role] && (!el || (el.isConnected && !el.disabled && !el.readOnly));
    })
  );
}

/** Keep node references in their own document. A later selection invalidates the first. */
export function prepareFill(
  doc: Document,
  request: Extract<FillProbe, { type: "fill-prepare" }>,
  scan = () => fieldsFor(doc, request.role),
): string | null {
  const fields = scan();
  if (!fields || !current(doc, request.url)) return null;
  const ticket = randomId();
  selections.set(doc, { ...request, fields, ticket, scan });
  return ticket;
}

function selection(doc: Document, msg: Pick<TabFillMessage, "id" | "url" | "ticket" | "role">) {
  const pending = selections.get(doc);
  if (
    !pending ||
    pending.ticket !== msg.ticket ||
    pending.role !== msg.role ||
    pending.url !== msg.url ||
    (pending.id !== undefined && pending.id !== msg.id) ||
    !current(doc, msg.url) ||
    !sameFields(pending.fields, pending.scan())
  )
    return null;
  return pending.fields;
}

export function probeFill(doc: Document, msg: FillProbe): string | null {
  if (!current(doc, msg.url)) return null;
  if (msg.type === "fill-prepare") return prepareFill(doc, msg);
  if (msg.type === "fill-ready") return selection(doc, msg) ? msg.ticket : null;
  const page = pages.get(doc);
  if (page?.url === msg.url) return page.key;
  const key = randomId();
  pages.set(doc, { url: msg.url, key });
  return key;
}

export function fillFromBackground(doc: Document, msg: TabFillMessage): TabFillReply {
  if (!current(doc, msg.url)) return NONE;
  // Native-approved agent fills use their own one-shot claim and exact URL.
  const target = msg.exactUrl && !msg.ticket ? fieldsFor(doc, msg.role) : selection(doc, msg);
  if (!target) return NONE;
  if (msg.ticket) selections.delete(doc);
  const filled = fillLogin(target, msg.credentials);
  return {
    filled,
    totpWanted:
      !msg.role && filled && !!target.password && !!msg.credentials.password && !target.totp,
  };
}
