import type { NativeClient } from "@/lib/bridge/native-client";
import { BridgeError } from "@/lib/bridge/native-client";
import type { LoginCheck } from "@/lib/bridge/protocol";
import { webOrigin } from "@/lib/bridge/sender-policy";
import { IOS_SAFARI } from "@/lib/ios-safari";
import type { SaveAnswer, SavePromptInfo } from "./messages";

/** A submitted login waiting for the user's answer; kept in memory only, per tab. */
interface Pending {
  submission: string;
  topOrigin?: string;
  ready: boolean;
  warning?: "save" | "rule";
  timer: ReturnType<typeof setTimeout>;
  url: string;
  origin: string;
  username: string;
  password: string;
  /** `null` while the desktop is locked. */
  check: LoginCheck | null;
  expires: number;
}

/** How long a submitted login waits for an answer (covers the post-login page load). */
export const PENDING_MS = 3 * 60_000;

interface PendingDeps {
  client: Pick<NativeClient, "request">;
  isNever: (origin: string) => Promise<boolean>;
  addNever: (origin: string) => Promise<void>;
  /** Tells the tab's content script to query the prompt. */
  notify: (tabId: number) => void;
  openApp: () => Promise<void>;
  now?: () => number;
}

/** Background state of the save-login prompt (docs/tech/browser-extension.md § Saving logins). */
export class PendingSaves {
  #byTab = new Map<number, Pending>();
  /** Saves still on their way to the desktop, per tab: a check must not overtake them. */
  #saving = new Map<number, Promise<unknown>>();
  #deps: PendingDeps;
  #epoch = 0;
  #locked = false;

  constructor(deps: PendingDeps) {
    this.#deps = deps;
  }

  #now(): number {
    return this.#deps.now?.() ?? Date.now();
  }

  /** A form on `url` in `tabId` was submitted: ask the desktop whether to prompt. */
  async submitted(
    tabId: number,
    url: string,
    username: string,
    password: string,
    topOrigin?: string,
  ): Promise<void> {
    const wasVisible = this.#byTab.get(tabId)?.ready;
    this.forget(tabId);
    const origin = new URL(url).origin;
    const pending: Pending = {
      submission: crypto.randomUUID(),
      url,
      origin,
      topOrigin,
      username,
      password,
      check: null,
      ready: false,
      expires: this.#now() + PENDING_MS,
      timer: setTimeout(() => {
        if (this.#byTab.get(tabId) === pending) {
          this.forget(tabId);
          if (pending.ready || wasVisible) this.#deps.notify(tabId);
        }
      }, PENDING_MS),
    };
    this.#byTab.set(tabId, pending);
    // Serialise the check behind a previous save, and ignore replies for replaced documents/submissions.
    await this.#saving.get(tabId)?.catch(() => {});
    if (this.#byTab.get(tabId) !== pending) return;
    const show = !(await this.#deps.isNever(origin)) && (await this.#check(tabId, pending));
    if (this.#byTab.get(tabId) !== pending) return;
    if (!show) {
      this.forget(tabId);
      if (wasVisible) this.#deps.notify(tabId);
      return;
    }
    pending.ready = true;
    this.#deps.notify(tabId);
  }

  #requestCheck(p: Pending, authenticate = false): Promise<LoginCheck> {
    return this.#deps.client.request("login_check", {
      username: p.username,
      password: p.password,
      url: p.url,
      ...(authenticate && { authenticate: true }),
    });
  }

  #current(tabId: number, p: Pending): boolean {
    return this.#byTab.get(tabId) === p && this.#now() < p.expires;
  }

  async #check(tabId: number, p: Pending, confirmed = false): Promise<boolean> {
    if (IOS_SAFARI)
      return this.#deps.client.request("status", {}).then(
        () => true,
        () => false,
      );
    while (this.#current(tabId, p)) {
      const epoch = this.#epoch;
      const result = await this.#requestCheck(p).catch((err: unknown) =>
        err instanceof BridgeError && err.code === "locked" ? null : undefined,
      );
      if (!this.#current(tabId, p)) return false;
      if (epoch !== this.#epoch) {
        if (!this.#locked) continue;
        p.check = null;
        return true;
      }
      if (result === undefined) {
        if (confirmed) this.#warn(p);
        return confirmed;
      }
      if (result?.action === "none") return false;
      p.check = result;
      return true;
    }
    return false;
  }

  #warn(p: Pending, manualUrl = false): void {
    // The answering document may be gone. A warning needs no credentials or form metadata.
    p.username = p.password = p.url = p.origin = "";
    p.topOrigin = undefined;
    p.check = null;
    p.warning = manualUrl ? "rule" : "save";
    p.submission = crypto.randomUUID();
    p.ready = true;
  }

  #lock(tabId: number, p: Pending): void {
    // Invalidate answers to the previous view, even if the next check has the same action.
    p.submission = crypto.randomUUID();
    p.check = null;
    p.ready = true;
    this.#deps.notify(tabId);
  }

  locked(): void {
    if (IOS_SAFARI) return;
    this.#epoch++;
    this.#locked = true;
    for (const [tabId, p] of this.#byTab) {
      if (p.ready && !p.warning) this.#lock(tabId, p);
    }
  }

  async unlocked(): Promise<void> {
    if (IOS_SAFARI) return;
    this.#epoch++;
    this.#locked = false;
    for (const [tabId, p] of this.#byTab) {
      if (p.ready && !p.warning && !p.check) await this.#recheck(tabId, p);
    }
  }

  async #recheck(tabId: number, p: Pending, confirmed = false): Promise<boolean> {
    if (p.check || p.warning || !this.#current(tabId, p)) return false;
    p.ready = false;
    const show = await this.#check(tabId, p, confirmed);
    if (this.#byTab.get(tabId) !== p) return false;
    if (!show) this.forget(tabId);
    else p.ready = true;
    this.#deps.notify(tabId);
    return true;
  }

  #visible(tabId: number, topUrl?: string): Pending | null {
    const p = this.#byTab.get(tabId);
    if (!p || p.expires <= this.#now()) {
      this.forget(tabId);
      return null;
    }
    if (!p.ready || (p.topOrigin && webOrigin(topUrl) !== p.topOrigin)) return null;
    return p;
  }

  info(tabId: number, topUrl?: string): SavePromptInfo | null {
    const p = this.#visible(tabId, topUrl);
    if (!p) return null;
    if (p.warning)
      return {
        submission: p.submission,
        action: "warning",
        ...(p.warning === "rule" && { manualUrl: true as const }),
        host: "",
        username: "",
        title: null,
        vaults: [],
      };
    const origin = {
      submission: p.submission,
      ...(p.topOrigin ? { frame: { origin: p.origin, topOrigin: p.topOrigin } } : {}),
    };
    const host = new URL(p.origin).host;
    if (!p.check)
      return { ...origin, action: "locked", host, username: p.username, title: null, vaults: [] };
    const { action: checked } = p.check;
    const action = checked === "update" || checked === "add_site" ? checked : "save";
    return {
      ...origin,
      action,
      host,
      username: p.username,
      title: p.check.title,
      vaults: p.check.vaults,
    };
  }

  async answer(
    tabId: number,
    submission: string,
    answer: SaveAnswer,
    vault?: string,
    topUrl?: string,
  ): Promise<boolean> {
    const p = this.#visible(tabId, topUrl);
    if (!p || p.submission !== submission) return false;
    if (p.warning && answer !== "dismiss") return false;
    if (answer === "open-app") {
      if (IOS_SAFARI) return this.#review(tabId, p);
      if (p.check) return false;
      await this.#deps.openApp();
      if (this.#byTab.get(tabId) === p && !p.check) this.#deps.notify(tabId);
      return true;
    }
    if (answer === "recheck") return !IOS_SAFARI && this.#recheck(tabId, p);
    if (answer === "never" || answer === "dismiss") {
      this.forget(tabId);
      if (answer === "never") await this.#deps.addNever(p.origin);
      return true;
    }
    if (!p.check) return false;
    if (answer === "save-new" && p.check.action !== "add_site") return false;
    const into = answer === "save" && p.check.item_id;
    if (into && (!p.check.vault_id || !p.check.revision)) {
      this.#warn(p);
      this.#deps.notify(tabId);
      return true;
    }
    const epoch = this.#epoch;
    vault ??= p.check.vaults.length === 1 ? p.check.vaults[0]?.id : undefined;
    if (!into && !p.check.vaults.some((v) => v.id === vault)) return false;
    p.ready = false;
    const saving = this.#deps.client.request("login_save", {
      username: p.username,
      password: p.password,
      url: p.url,
      ...(into
        ? {
            item_id: into,
            vault: p.check.vault_id ?? undefined,
            revision: p.check.revision ?? undefined,
            ...(p.check.action === "add_site" && { add_site: true }),
          }
        : { vault, ...(answer === "save-new" && { save_new: true as const }) }),
    });
    this.#saving.set(tabId, saving);
    try {
      await saving;
    } catch (error) {
      if (!this.#current(tabId, p)) return true;
      const code = error instanceof BridgeError ? error.code : "internal";
      if (code === "not_found" || (!IOS_SAFARI && (code === "locked" || code === "read_only"))) {
        p.submission = crypto.randomUUID();
        p.check = null;
        if (!IOS_SAFARI && (code !== "locked" || (epoch !== this.#epoch && !this.#locked)))
          await this.#recheck(tabId, p, true);
        else this.#lock(tabId, p);
        return true;
      }
      if (IOS_SAFARI && code === "locked") return true;
      this.#warn(p, code === "url_mismatch");
      this.#deps.notify(tabId);
    } finally {
      if (this.#byTab.get(tabId) === p && !p.ready) this.forget(tabId);
      if (this.#saving.get(tabId) === saving) this.#saving.delete(tabId);
    }
    return true;
  }

  async #review(tabId: number, p: Pending): Promise<boolean> {
    if (p.check) return false;
    p.ready = false;
    const result = await this.#requestCheck(p, true).catch((error: unknown) => {
      if (this.#byTab.get(tabId) === p) this.forget(tabId);
      throw error;
    });
    if (this.#byTab.get(tabId) !== p) return false;
    if (result.action === "none" || p.expires <= this.#now()) {
      this.forget(tabId);
      return true;
    }
    p.check = result;
    p.ready = true;
    this.#deps.notify(tabId);
    return true;
  }

  forget(tabId: number): void {
    clearTimeout(this.#byTab.get(tabId)?.timer);
    this.#byTab.delete(tabId);
  }
}
