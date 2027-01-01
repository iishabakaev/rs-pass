import { t } from "@lingui/core/macro";
import { browser } from "wxt/browser";
import type { ConditionalPasskeys } from "@/features/passkey/conditional";
import { callBridge } from "@/lib/bridge/call";
import {
  type DesktopEventMessage,
  type FillField,
  isDesktopEventMessage,
  isFillProbe,
  isGenerateFillMessage,
  isLocateLoginMessage,
  isOpenMenuMessage,
  isTabFillMessage,
} from "@/lib/bridge/internal";
import type { Suggestion } from "@/lib/bridge/protocol";
import {
  type FieldRole,
  fieldsForInput,
  findNewPasswordTarget,
  isFieldType,
  type LoginFields,
  newPasswordGroup,
  type Scan,
  scanScope,
  scopeOf,
} from "@/lib/forms/detect";
import { ScanCache } from "@/lib/forms/scan-cache";
import { InlineMenu, type MenuEntry } from "@/lib/inline-menu/inline-menu";
import { IOS_SAFARI } from "@/lib/ios-safari";
import { fillFromBackground, prepareFill, probeFill, sameFields } from "./background-fill";
import { claimIfLogin } from "./content-frame";
import {
  GENERATE_KEY,
  generateEntry,
  loginEntries,
  type SuggestResult,
  UNLOCK_KEY,
} from "./menu-entries";

/** Fills a desktop-generated password into `fields` (`features/generate`, passed in by the entrypoint). */
type GenerateInto = (fields: HTMLInputElement[]) => Promise<boolean>;

type Target =
  | { kind: "login"; role: FieldRole; fields: LoginFields }
  | { kind: "new-password"; group: HTMLInputElement[] };

const NO_FIELDS: LoginFields = { username: null, password: null, totp: null };

/** What the inline menu offers on `el`; `forced` (context menu, shortcut) overrides detection. */
function targetFor(el: HTMLInputElement, scan: Scan, forced?: FillField): Target | null {
  const hit = fieldsForInput(el, scan);
  if (forced) {
    const fields = { ...NO_FIELDS, [forced]: el };
    return { kind: "login", role: forced, fields };
  }
  const group = newPasswordGroup(el, scan);
  if (group) return { kind: "new-password", group };
  return hit ? { kind: "login", ...hit } : null;
}

const activeInput = (doc: Document): HTMLInputElement | null =>
  doc.activeElement instanceof HTMLInputElement ? doc.activeElement : null;

/**
 * Inline menu on login and new password fields + fills requested by the background (popup,
 * shortcut, context menu). `autocomplete="off"` is ignored: filling only ever happens on an
 * explicit user choice.
 */
class AutofillController {
  #doc: Document;
  #menu: InlineMenu;
  #seq = 0;
  #authenticating: HTMLInputElement | null = null;
  #generateInto: GenerateInto;
  #conditional?: ConditionalPasskeys;
  #scans = new ScanCache();

  constructor(doc: Document, generateInto: GenerateInto, conditional?: ConditionalPasskeys) {
    this.#doc = doc;
    this.#generateInto = generateInto;
    this.#conditional = conditional;
    this.#menu = new InlineMenu(doc);
  }

  start(): void {
    this.#conditional?.onChange(() => {
      this.#seq++;
      this.#menu.close();
      this.#onFocus(activeInput(this.#doc));
    });
    const capture = { capture: true };
    this.#doc.addEventListener("focusin", (e) => this.#onFocus(e.target), capture);
    if (IOS_SAFARI) {
      this.#doc.addEventListener(
        "click",
        (event) => {
          if (event.isTrusted && !this.#menu.anchor && event.target === this.#doc.activeElement)
            this.#onFocus(event.target);
        },
        capture,
      );
    }
    this.#doc.addEventListener(
      "focusout",
      (e) => {
        if (e.target === this.#menu.anchor) this.#menu.close();
      },
      capture,
    );
    this.#doc.addEventListener(
      "keydown",
      (e) => {
        if (e.target === this.#menu.anchor && this.#menu.handleKey(e)) {
          e.preventDefault();
          e.stopImmediatePropagation();
        }
      },
      capture,
    );
    browser.runtime.onMessage.addListener((msg, sender, sendResponse) => {
      if (sender.id !== browser.runtime.id || sender.tab) return undefined;
      if (isFillProbe(msg)) sendResponse(probeFill(this.#doc, msg));
      else if (isTabFillMessage(msg)) sendResponse(fillFromBackground(this.#doc, msg));
      else if (isLocateLoginMessage(msg)) claimIfLogin(this.#doc, msg);
      else if (isDesktopEventMessage(msg)) this.#onDesktopEvent(msg.event);
      else if (isOpenMenuMessage(msg)) {
        const bound = probeFill(this.#doc, { ...msg, type: "fill-ready" });
        const el = bound ? activeInput(this.#doc) : null;
        if (!el) sendResponse({ opened: false });
        else void this.#suggestFor(el, msg.role).then((opened) => sendResponse({ opened }));
        return el ? true : undefined;
      } else if (isGenerateFillMessage(msg)) {
        void this.#generateForPage().then((filled) => sendResponse({ filled }));
        return true;
      }
      return undefined;
    });
    this.#onFocus(activeInput(this.#doc));
  }

  #onFocus(target: EventTarget | null): void {
    if (target && target === this.#authenticating) return;
    if (target instanceof HTMLInputElement && isFieldType(target)) void this.#suggestFor(target);
  }

  #onDesktopEvent(event: DesktopEventMessage["event"]): void {
    this.#seq++;
    this.#menu.close();
    if (event !== "not_paired" && this.#doc.hasFocus()) this.#onFocus(activeInput(this.#doc));
  }

  /** Shows the menu for `el`; true if it opened. */
  async #suggestFor(el: HTMLInputElement, forced?: FillField): Promise<boolean> {
    const url = location.href;
    const target = targetFor(el, this.#scans.for(el), forced);
    const conditional = !forced && this.#conditional?.eligible(el) ? this.#conditional : null;
    if (!target && !conditional) return false;
    const mine = ++this.#seq;
    if (target?.kind === "new-password") {
      this.#menu.show(el, [generateEntry()], (e) => void this.#choose(el, e, forced));
      return true;
    }
    const [res, passkeys] = await Promise.all([
      target ? callBridge("suggest") : null,
      conditional?.entries(el) ?? [],
    ]);
    if (mine !== this.#seq || this.#doc.activeElement !== el || url !== location.href) return false;
    let result: SuggestResult | null = res?.ok ? res.result : null;
    if (res && !res.ok && res.error === "locked") result = { unlocked: false, items: [] };
    const entries = [...passkeys, ...(result && target ? loginEntries(result, target.role) : [])];
    this.#menu.show(el, entries, (e) => {
      if (mine !== this.#seq || url !== location.href) return;
      if (passkeys.some((passkey) => passkey === e)) void conditional?.choose(e.key, el);
      else if (target?.kind === "login") {
        const current = targetFor(el, scanScope(scopeOf(el)), forced);
        if (current?.kind === "login" && sameFields(target.fields, current.fields))
          void this.#choose(
            el,
            e,
            forced,
            result?.items.find((s) => s.id === e.key),
          );
      }
    });
    return entries.length > 0;
  }

  async #choose(
    el: HTMLInputElement,
    entry: MenuEntry,
    forced?: FillField,
    row?: Suggestion,
  ): Promise<void> {
    if (this.#authenticating) return;
    if (IOS_SAFARI && entry.key === UNLOCK_KEY) {
      await this.#authenticateSuggestions(el, forced);
      return;
    }
    if (entry.key === UNLOCK_KEY || entry.requiresUnlock) {
      await callBridge("open_app");
      return;
    }
    // Fresh scans: the fill must hit the fields as they are now.
    const before = targetFor(el, scanScope(scopeOf(el)), forced);
    if (entry.key === GENERATE_KEY) {
      if (before?.kind === "new-password") await this.#generateInto(before.group);
      return;
    }
    if (before?.kind !== "login") return;
    const mine = this.#seq;
    const url = location.href;
    const ticket = prepareFill(
      this.#doc,
      { type: "fill-prepare", url, role: forced, id: entry.key },
      () => {
        if (mine !== this.#seq || this.#doc.activeElement !== el || !el.isConnected) return null;
        const hit = targetFor(el, scanScope(scopeOf(el)), forced);
        return hit?.kind === "login" && hit.role === before.role ? hit.fields : null;
      },
    );
    if (!ticket) return;
    if (IOS_SAFARI) this.#authenticating = el;
    const res = await callBridge<"fill", { filled: boolean }>("fill", {
      id: entry.key,
      ticket,
      role: forced,
      vault: row?.vault,
      revision: row?.revision,
    });
    this.#authenticating = null;
    if (mine !== this.#seq || url !== location.href) return;
    if (!res.ok && IOS_SAFARI && res.error !== "locked" && this.#doc.activeElement === el)
      this.#menu.show(
        el,
        [
          {
            key: "dismiss",
            title: t`Open rs-pass to enable biometric unlock or copy the login from your vault.`,
          },
        ],
        () => {},
      );
  }

  async #authenticateSuggestions(el: HTMLInputElement, forced?: FillField): Promise<void> {
    const url = location.href;
    const mine = this.#seq;
    this.#authenticating = el;
    const res = await callBridge("suggest", { authenticate: true });
    this.#authenticating = null;
    if (mine !== this.#seq || this.#doc.activeElement !== el || url !== location.href) return;
    const target = targetFor(el, scanScope(scopeOf(el)), forced);
    if (target?.kind !== "login") return;
    if (!res.ok && res.error === "locked") return;
    const entries = res.ok ? loginEntries(res.result, target.role) : [];
    this.#menu.show(
      el,
      entries.length
        ? entries
        : [
            {
              key: "dismiss",
              title: res.ok
                ? t`No matching logins`
                : t`Open rs-pass to enable biometric unlock or copy the login from your vault.`,
            },
          ],
      (entry) => {
        if (entry.key !== "dismiss" && mine === this.#seq && url === location.href)
          void this.#choose(el, entry, forced);
      },
    );
  }

  async #generateForPage(): Promise<boolean> {
    const group = findNewPasswordTarget(this.#doc);
    const active = activeInput(this.#doc);
    const fields = group.length ? group : active?.type === "password" ? [active] : [];
    return this.#generateInto(fields);
  }
}

export function startAutofill(
  doc: Document,
  generateInto: GenerateInto,
  conditional?: ConditionalPasskeys,
): void {
  new AutofillController(doc, generateInto, conditional).start();
}
