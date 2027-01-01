import { t } from "@lingui/core/macro";
import { isGenuineInput, markShown } from "./page-ui-guard";
import { PROMPT_CSS } from "./prompt-styles";

export interface PromptChoice {
  key: string;
  label: string;
  detail?: string | null;
  primary?: boolean;
}

export interface PromptView {
  initialFocus?: "close";
  title: string;
  note?: string | null;
  accounts?: PromptChoice[];
  actions: PromptChoice[];
}

/** Resolved by `ask` when the user closes the prompt (×, Esc) or another prompt replaces it. */
export const CANCEL = "cancel";

/** A flow's view of the prompt; `PagePrompt` in the page, a fake in tests. */
export interface Prompter {
  /** Shows `view` (replacing any open one) and resolves with the chosen key or `CANCEL`. */
  ask(view: PromptView): Promise<string>;
  close(): void;
}

/**
 * Only real user input on the visible prompt may act: page scripts can dispatch synthetic
 * clicks and keys, or hide the prompt over a lure (`isGenuineInput`).
 */
export type UserEventCheck = (e: Event, host: Element) => boolean;

/**
 * In-page dialog in a closed shadow root: the page can neither read nor click into it. `tag`
 * names the host element (one per feature, so prompts of different features can be told apart).
 */
export class PagePrompt implements Prompter {
  #doc: Document;
  #tag: string;
  #isUser: UserEventCheck;
  #host: HTMLElement | null = null;
  #root: ShadowRoot | null = null;
  #previousFocus: HTMLElement | null = null;
  #resolve: ((key: string) => void) | null = null;

  constructor(doc: Document, tag: string, isUser: UserEventCheck = isGenuineInput) {
    this.#doc = doc;
    this.#tag = tag;
    this.#isUser = isUser;
  }

  ask(view: PromptView): Promise<string> {
    this.close();
    return new Promise((resolve) => {
      this.#resolve = resolve;
      this.#render(view);
    });
  }

  close(): void {
    const previous = this.#host === this.#doc.activeElement ? this.#previousFocus : null;
    const resolve = this.#resolve;
    this.#host?.remove();
    this.#host = this.#root = null;
    this.#previousFocus = null;
    this.#resolve = null;
    if (previous?.isConnected) previous.focus({ preventScroll: true });
    resolve?.(CANCEL);
  }

  #genuine(e: Event): boolean {
    return !!this.#host && this.#isUser(e, this.#host);
  }

  #settle(key: string): void {
    const resolve = this.#resolve;
    this.#resolve = null;
    this.close();
    resolve?.(key);
  }

  #render(view: PromptView): void {
    const host = this.#doc.createElement(this.#tag);
    const root = host.attachShadow({ mode: "closed" });
    const style = this.#doc.createElement("style");
    style.textContent = PROMPT_CSS;
    const dialog = this.#el("div", "dialog");
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-labelledby", "title");
    dialog.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !e.isComposing && this.#genuine(e)) {
        e.preventDefault();
        e.stopPropagation();
        this.#settle(CANCEL);
      }
    });
    dialog.append(this.#head(view.title));
    if (view.note) {
      const note = this.#el("p", "note", view.note);
      note.id = "note";
      dialog.setAttribute("aria-describedby", note.id);
      dialog.append(note);
    }
    if (view.accounts?.length) {
      const list = this.#el("ul", "accounts");
      for (const a of view.accounts) list.append(this.#li(this.#button(a, "account")));
      dialog.append(list);
    }
    const actions = this.#el("div", "actions");
    for (const a of view.actions) actions.append(this.#button(a, a.primary ? "primary" : ""));
    dialog.append(actions);
    root.append(style, dialog);
    const active = this.#doc.activeElement;
    this.#previousFocus = active instanceof HTMLElement ? active : null;
    this.#doc.documentElement.append(host);
    markShown(host);
    this.#host = host;
    this.#root = root;
    const first =
      dialog.querySelector(view.initialFocus === "close" ? ".close" : ".account, .primary") ??
      dialog.querySelector("button");
    if (first instanceof HTMLElement) first.focus({ preventScroll: true });
  }

  #head(title: string): HTMLElement {
    const head = this.#el("div", "head");
    const h = this.#el("h2", "title", title);
    h.id = "title";
    const close = this.#button({ key: CANCEL, label: "×" }, "close");
    close.setAttribute("aria-label", t`Close`);
    head.append(h, close);
    return head;
  }

  #button(choice: PromptChoice, className: string): HTMLButtonElement {
    const b = this.#el("button", className);
    b.type = "button";
    b.dataset.key = choice.key;
    b.append(this.#el("span", "label", choice.label));
    if (choice.detail) b.append(this.#el("span", "detail", choice.detail));
    b.addEventListener("click", (e) => {
      if (this.#genuine(e)) this.#settle(choice.key);
    });
    return b;
  }

  #li(child: HTMLElement): HTMLLIElement {
    const li = this.#doc.createElement("li");
    li.append(child);
    return li;
  }

  #el<K extends keyof HTMLElementTagNameMap>(
    tag: K,
    className: string,
    text?: string,
  ): HTMLElementTagNameMap[K] {
    const el = this.#doc.createElement(tag);
    if (className) el.className = className;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  /** Test hook: the rendered buttons, reachable only from the extension's own world. */
  get buttons(): HTMLButtonElement[] {
    return this.#root ? [...this.#root.querySelectorAll("button")] : [];
  }
}
