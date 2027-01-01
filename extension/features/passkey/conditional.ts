import { t } from "@lingui/core/macro";
import type { PasskeyAccount, WebAuthnJson } from "@/lib/bridge/protocol";
import type { MenuEntry } from "@/lib/inline-menu/inline-menu";
import { allowedAccounts, type FlowDeps, rpIdFor } from "./flow";
import type { Outcome } from "./page-messages";

interface PendingGet {
  serial: number;
  rpId: string;
  options: WebAuthnJson;
  accounts: Map<string, PasskeyAccount>;
  browsing: boolean;
  query: number;
  selected: boolean;
  settle: (outcome: Outcome) => void;
}

export function isPasskeyInput(el: HTMLInputElement): boolean {
  return (
    !el.disabled &&
    !el.readOnly &&
    ["text", "email", "tel", "url"].includes(el.type) &&
    el.autocomplete.toLowerCase().trim().split(/\s+/).at(-1) === "webauthn"
  );
}

/** A conditional request exposes choices only inside the extension's guarded inline menu. */
export class ConditionalPasskeys {
  #pending: PendingGet | null = null;
  #serial = 0;
  #changed: () => void = () => {};
  #call: FlowDeps["call"];
  #host: string;

  constructor(host: string, call: FlowDeps["call"]) {
    this.#host = host;
    this.#call = call;
  }

  onChange(refresh: () => void): void {
    this.#changed = refresh;
  }

  begin(options: WebAuthnJson): Promise<Outcome> {
    this.cancel();
    const rpId = rpIdFor("get", options, this.#host);
    if (!rpId) return Promise.resolve({ kind: "fallback" });
    return new Promise((settle) => {
      this.#pending = {
        serial: ++this.#serial,
        rpId,
        options,
        accounts: new Map(),
        browsing: false,
        query: 0,
        selected: false,
        settle,
      };
      this.#changed();
    });
  }

  cancel(): void {
    const old = this.#pending;
    if (!old) return;
    this.#pending = null;
    old.settle({ kind: "fallback" });
    this.#changed();
  }

  eligible(el: HTMLInputElement): boolean {
    return this.#pending !== null && isPasskeyInput(el);
  }

  async entries(el: HTMLInputElement): Promise<MenuEntry[]> {
    const pending = this.#pending;
    if (!pending || pending.selected || !isPasskeyInput(el)) return [];
    // Page scripts can observe the menu host. Do not vary it with account availability
    // until the user activates this row in the guarded closed shadow root.
    if (!pending.browsing)
      return [{ key: `passkey-start:${pending.serial}`, title: t`Sign in with a passkey` }];
    const revision = ++pending.query;
    const reply = await this.#call("passkey_list", { rp_id: pending.rpId });
    if (this.#pending !== pending || pending.selected || pending.query !== revision) return [];
    pending.accounts.clear();
    const accounts = reply.ok
      ? allowedAccounts(reply.result.items, pending.options.allowCredentials)
      : [];
    if (!accounts.length) {
      return [
        {
          key: `passkey-open:${pending.serial}`,
          title: reply.ok ? t`No matching passkeys` : t`Open rs-pass`,
          subtitle: reply.ok ? t`Open rs-pass` : null,
        },
      ];
    }
    return accounts.map((account) => {
      const key = `rs-pass:passkey:${pending.serial}:${account.credential_id}`;
      pending.accounts.set(key, account);
      return {
        key,
        title: account.user_name || account.user_display_name || pending.rpId,
        subtitle: t`Passkey`,
      };
    });
  }

  async choose(key: string, el: HTMLInputElement): Promise<void> {
    const pending = this.#pending;
    if (
      !pending ||
      pending.selected ||
      !isPasskeyInput(el) ||
      el.ownerDocument.activeElement !== el
    )
      return;
    if (key === `passkey-start:${pending.serial}`) {
      pending.browsing = true;
      this.#changed();
      return;
    }
    if (key === `passkey-open:${pending.serial}`) {
      await this.#call("open_app");
      return;
    }
    const account = pending.accounts.get(key);
    if (!account) return;
    pending.selected = true;
    let outcome: Outcome = { kind: "error", name: "NotAllowedError" };
    try {
      const signed = await this.#call("passkey_get", {
        options: pending.options,
        credential_id: account.credential_id,
      });
      if (signed.ok) outcome = { kind: "credential", credential: signed.result.credential };
    } catch {
      // A disconnected extension leaves the request with the same redacted failure.
    } finally {
      if (this.#pending === pending) {
        this.#pending = null;
        pending.settle(outcome);
        this.#changed();
      }
    }
  }
}
