import { t } from "@lingui/core/macro";
import { isGenuineInput, markShown } from "@/lib/page-ui-guard";
import type { UserEventCheck } from "@/lib/prompt";
import { menuKey } from "./menu-state";
import { MENU_CSS } from "./menu-styles";

export interface MenuEntry {
  key: string;
  title: string;
  subtitle?: string | null;
  requiresUnlock?: boolean;
}

type ChooseHandler = (entry: MenuEntry) => void;

/** Suggestion list anchored under a field, in a closed shadow root. Focus stays in the field. */
export class InlineMenu {
  #doc: Document;
  #host: HTMLElement | null = null;
  #list: HTMLUListElement | null = null;
  #status: HTMLElement | null = null;
  #anchor: HTMLInputElement | null = null;
  #entries: MenuEntry[] = [];
  #active = -1;
  #onChoose: ChooseHandler = () => {};
  #reposition = () => this.#place();
  #isUser: UserEventCheck;

  constructor(doc: Document, isUser: UserEventCheck = isGenuineInput) {
    this.#doc = doc;
    this.#isUser = isUser;
  }

  get anchor(): HTMLInputElement | null {
    return this.#anchor;
  }

  show(anchor: HTMLInputElement, entries: MenuEntry[], onChoose: ChooseHandler): void {
    // A refresh for the same field (a second suggest right after load, or after unlock) keeps
    // the highlighted entry: otherwise Enter typed in between would reach the page and submit.
    const kept = anchor === this.#anchor ? this.#entries[this.#active]?.key : undefined;
    this.close();
    if (!entries.length) return;
    this.#anchor = anchor;
    this.#entries = entries;
    this.#onChoose = onChoose;
    this.#render();
    const index = entries.findIndex((e) => e.key === kept);
    if (index >= 0) this.#highlight(index);
    const win = this.#doc.defaultView;
    win?.addEventListener("scroll", this.#reposition, true);
    win?.addEventListener("resize", this.#reposition);
  }

  close(): void {
    const win = this.#doc.defaultView;
    win?.removeEventListener("scroll", this.#reposition, true);
    win?.removeEventListener("resize", this.#reposition);
    this.#host?.remove();
    this.#host = this.#list = this.#status = this.#anchor = null;
    this.#entries = [];
    this.#active = -1;
  }

  /** Handles a keydown on the anchor; true if consumed. Only genuine user input chooses. */
  handleKey(event: KeyboardEvent): boolean {
    if (!this.#anchor || !event.isTrusted || event.isComposing) return false;
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return false;
    const { active, action } = menuKey(event.key, this.#active, this.#entries.length);
    if (action === "none") return false;
    if (action === "close") this.close();
    else if (action === "move") this.#highlight(active);
    else if (this.#genuine(event)) this.#choose(active);
    return true;
  }

  #genuine(e: Event): boolean {
    return !!this.#host && this.#isUser(e, this.#host);
  }

  #choose(index: number): void {
    const entry = this.#entries[index];
    const onChoose = this.#onChoose;
    this.close();
    if (entry) onChoose(entry);
  }

  #render(): void {
    const host = this.#doc.createElement("rs-pass-menu");
    const root = host.attachShadow({ mode: "closed" });
    const style = this.#doc.createElement("style");
    style.textContent = MENU_CSS;
    const list = this.#doc.createElement("ul");
    list.className = "menu";
    list.setAttribute("role", "listbox");
    list.setAttribute("aria-label", t`rs-pass suggestions`);
    this.#entries.forEach((entry, i) => {
      list.append(this.#item(entry, i));
    });
    const status = this.#doc.createElement("div");
    status.className = "status";
    status.setAttribute("role", "status");
    root.append(style, list, status);
    this.#doc.documentElement.append(host);
    markShown(host);
    this.#host = host;
    this.#list = list;
    this.#status = status;
    this.#place();
    this.#announceAvailability(status);
  }

  #announceAvailability(status: HTMLElement): void {
    // Give assistive technology a rendered, empty live region before updating its text.
    const win = this.#doc.defaultView;
    win?.requestAnimationFrame(() => {
      win.requestAnimationFrame(() => {
        if (this.#status === status && this.#active < 0) {
          status.textContent = t`rs-pass suggestions available. Use the arrow keys to move and Enter to choose.`;
        }
      });
    });
  }

  #item(entry: MenuEntry, index: number): HTMLLIElement {
    const li = this.#doc.createElement("li");
    li.className = "item";
    li.setAttribute("role", "option");
    li.setAttribute("aria-selected", "false");
    const title = this.#doc.createElement("div");
    title.className = "title";
    title.textContent = entry.title;
    li.append(title);
    if (entry.subtitle) {
      const sub = this.#doc.createElement("div");
      sub.className = "sub";
      sub.textContent = entry.subtitle;
      li.append(sub);
    }
    // mousedown would blur the field; keep focus where the user typed.
    li.addEventListener("mousedown", (e) => e.preventDefault());
    li.addEventListener("click", (e) => {
      if (this.#genuine(e)) this.#choose(index);
    });
    return li;
  }

  #highlight(index: number): void {
    this.#active = index;
    this.#list?.querySelectorAll("li").forEach((li, i) => {
      li.setAttribute("aria-selected", String(i === index));
      if (i === index) li.scrollIntoView?.({ block: "nearest" });
    });
    const entry = this.#entries[index];
    if (this.#status && entry) {
      this.#status.textContent = [entry.title, entry.subtitle].filter(Boolean).join(". ");
    }
  }

  #place(): void {
    const win = this.#doc.defaultView;
    if (!this.#anchor || !this.#list || !win) return;
    const rect = this.#anchor.getBoundingClientRect();
    const width = this.#doc.documentElement.clientWidth || win.innerWidth;
    const inset = 4;
    const menuWidth = Math.min(360, Math.max(220, rect.width), width - 2 * inset);
    const below = win.innerHeight - rect.bottom - 2 * inset;
    const above = rect.top - 2 * inset;
    const flip = below < Math.min(280, this.#list.scrollHeight) && above > below;
    this.#list.style.top = flip ? "auto" : `${rect.bottom + inset}px`;
    this.#list.style.bottom = flip ? `${win.innerHeight - rect.top + inset}px` : "auto";
    this.#list.style.left = `${Math.max(inset, Math.min(rect.left, width - menuWidth - inset))}px`;
    this.#list.style.width = `${menuWidth}px`;
    this.#list.style.maxHeight = `${Math.max(0, Math.min(280, flip ? above : below))}px`;
  }

  /** Test hook: rendered entries and highlight, read through the closed root's owner. */
  get state(): { titles: string[]; active: number; open: boolean } {
    return { titles: this.#entries.map((e) => e.title), active: this.#active, open: !!this.#host };
  }
}
