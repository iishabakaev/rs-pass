import { t } from "@lingui/core/macro";
import { browser } from "wxt/browser";
import { isPasskeyInput } from "@/features/passkey/conditional";
import type { FrameConditional } from "@/features/passkey/frame/content";
import {
  type FieldRole,
  fieldsForInput,
  isFieldType,
  type LoginFields,
  scanScope,
  scopeOf,
} from "@/lib/forms/detect";
import { fillLogin } from "@/lib/forms/fill";
import { InlineMenu, type MenuEntry } from "@/lib/inline-menu/inline-menu";
import { randomId } from "@/lib/request-id";
import type { FrameChoice, FrameReply } from "./messages";

const request = (message: FrameChoice): Promise<FrameReply> =>
  browser.runtime.sendMessage(message).catch(() => null) as Promise<FrameReply>;

interface Selection {
  input: HTMLInputElement;
  role: FieldRole;
  fields: LoginFields;
  ticket: string;
  url: string;
}

function sameGroup(selection: Selection): boolean {
  const { input, fields, role } = selection;
  if (!input.isConnected || input.disabled || input.readOnly || location.href !== selection.url)
    return false;
  const hit = fieldsForInput(input, scanScope(scopeOf(input)));
  return (
    hit?.role === role &&
    fields.username === hit.fields.username &&
    fields.password === hit.fields.password &&
    fields.totp === hit.fields.totp
  );
}

export function startFrameInline(doc: Document, conditional?: FrameConditional): void {
  const menu = new InlineMenu(doc);
  let selection: Selection | null = null;
  let revision = 0;

  async function choose(input: HTMLInputElement, role: FieldRole, entry: MenuEntry): Promise<void> {
    const hit = fieldsForInput(input, scanScope(scopeOf(input)));
    if (doc.activeElement !== input || hit?.role !== role) return;
    const ticket = randomId();
    const pending = { input, role, fields: hit.fields, url: location.href, ticket };
    selection = pending;
    const result = await request({ type: "frame-inline-choose", id: entry.key, role, ticket });
    if (selection !== pending) return;
    selection = null;
    if (!doc.hidden && result && "credentials" in result && sameGroup(pending))
      fillLogin(hit.fields, result.credentials);
  }

  async function list(input: HTMLInputElement, role: FieldRole, version: number): Promise<void> {
    const result = await request({ type: "frame-inline-list", role });
    if (version !== revision || doc.activeElement !== input) return;
    if (!result || !("entries" in result) || !result.entries.length) {
      const title = result ? t`No matching logins` : t`rs-pass is unavailable`;
      menu.show(input, [{ key: "dismiss", title }], () => {});
      return;
    }
    menu.show(input, result.entries, (entry) => {
      if (version === revision) void choose(input, role, entry);
    });
  }

  function focus(input: EventTarget | null): void {
    const version = ++revision;
    if (
      !(input instanceof HTMLInputElement) ||
      !isFieldType(input) ||
      input.disabled ||
      input.readOnly
    )
      return;
    if (selection && selection.input !== input) selection = null;
    const hit = fieldsForInput(input, scanScope(scopeOf(input)));
    if (selection) return;
    const passkey = isPasskeyInput(input) ? conditional?.choice() : null;
    const rows = [
      ...(passkey ? [{ key: "passkey", title: t`Sign in with a passkey` }] : []),
      ...(hit ? [{ key: "choose", title: t`Choose a login from rs-pass` }] : []),
    ];
    menu.show(input, rows, (entry) => {
      if (version !== revision) return;
      if (entry.key === "passkey") passkey?.();
      else if (hit) void list(input, hit.role, version);
    });
  }

  doc.addEventListener("focusin", (event) => focus(event.target), true);
  doc.addEventListener(
    "click",
    (event) => {
      if (!selection && !menu.anchor && event.isTrusted && event.target === doc.activeElement)
        focus(event.target);
    },
    true,
  );
  doc.addEventListener(
    "focusout",
    () => {
      revision++;
      menu.close();
    },
    true,
  );
  doc.addEventListener(
    "keydown",
    (event) => {
      if (event.target === menu.anchor && menu.handleKey(event)) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    },
    true,
  );
  browser.runtime.onMessage.addListener((msg, sender, respond) => {
    if (sender.id !== browser.runtime.id || sender.tab || msg?.type !== "frame-inline-ready")
      return undefined;
    respond(
      !!selection &&
        msg.ticket === selection.ticket &&
        msg.url === selection.url &&
        sameGroup(selection),
    );
    return undefined;
  });
  if (conditional) conditional.changed = () => focus(doc.activeElement);
  focus(doc.activeElement);
}
