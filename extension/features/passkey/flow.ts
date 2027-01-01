/** Isolated world: one WebAuthn request from the page → rs-pass prompt → desktop call. */
import type { InternalResponse } from "@/lib/bridge/internal";
import type {
  Method,
  Params,
  PasskeyAccount,
  Result,
  Suggestion,
  WebAuthnJson,
} from "@/lib/bridge/protocol";
import type { Prompter } from "@/lib/prompt";
import type { Outcome, PageOp } from "./page-messages";
import {
  accountIndex,
  createView,
  failedView,
  getView,
  lockedView,
  OTHER_DEVICE,
  RETRY,
  SAVE,
  SAVE_NEW,
  UNLOCK,
  waitingView,
} from "./prompt-views";

type BridgeFn = <M extends Method>(
  method: M,
  params?: Omit<Params<M>, "url">,
) => Promise<InternalResponse<Result<M>>>;

export interface FlowDeps {
  call: BridgeFn;
  prompt: Prompter;
  /** Host of the page (the isolated world's own `location`, not page input). */
  host: string;
  /** Resolves on the next desktop `unlocked` event. */
  waitUnlocked: () => Promise<void>;
}

const FALLBACK: Outcome = { kind: "fallback" };
const NOT_ALLOWED: Outcome = { kind: "error", name: "NotAllowedError" };
const LOCKED = "locked";
type Step = Outcome | typeof LOCKED;

/** Bounds unlock → retry rounds. */
const MAX_ROUNDS = 5;

const isObject = (v: unknown): v is WebAuthnJson => typeof v === "object" && v !== null;
const strOrNull = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const unpad = (s: string) => s.replace(/=+$/, "");

/** RP ID the browser would accept for this host (desktop re-checks against the PSL), else null. */
export function rpIdFor(op: PageOp, options: WebAuthnJson, host: string): string | null {
  const raw = op === "create" ? (isObject(options.rp) ? options.rp.id : undefined) : options.rpId;
  const rpId = (raw === undefined ? host : String(raw)).toLowerCase();
  const h = host.toLowerCase();
  return rpId && (h === rpId || h.endsWith(`.${rpId}`)) ? rpId : null;
}

const sameName = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/** The matching login of the new passkey's user, else one without a username; never another
 * user's login (`null`: a new login). */
export function pickLogin(items: Suggestion[], userName: string | null): Suggestion | null {
  const logins = items.filter((s) => s.match !== null && s.kind === "login");
  const unnamed = (s: Suggestion) => !s.username?.trim();
  if (userName === null) return logins.find(unnamed) ?? null;
  return (
    logins.find((s) => s.username !== null && sameName(s.username, userName)) ??
    logins.find(unnamed) ??
    null
  );
}

/** Honors `allowCredentials`; empty or missing list = any discoverable credential. */
export function allowedAccounts(items: PasskeyAccount[], allow: unknown): PasskeyAccount[] {
  const ids = Array.isArray(allow)
    ? allow.flatMap((d) => (isObject(d) && typeof d.id === "string" ? [unpad(d.id)] : []))
    : [];
  if (!Array.isArray(allow) || !allow.length) return items;
  const set = new Set(ids);
  return items.filter((a) => set.has(unpad(a.credential_id)));
}

const choiceOutcome = (key: string): Outcome => (key === OTHER_DEVICE ? FALLBACK : NOT_ALLOWED);

/**
 * Desktop answer after the user's choice. Any other failure is shown in the prompt, never handed
 * to the browser unasked: it would save or use a passkey outside rs-pass without a word.
 */
async function finish(
  deps: FlowDeps,
  op: PageOp,
  rpId: string,
  res: InternalResponse<{ credential: WebAuthnJson }>,
): Promise<Step> {
  if (res.ok) {
    return isObject(res.result?.credential)
      ? { kind: "credential", credential: res.result.credential }
      : NOT_ALLOWED;
  }
  if (res.error === "passkey_exists") return { kind: "error", name: "InvalidStateError" };
  if (res.error === "locked") return LOCKED;
  return choiceOutcome(await deps.prompt.ask(failedView(op, rpId, res.error)));
}

async function createOnce(deps: FlowDeps, rpId: string, options: WebAuthnJson): Promise<Step> {
  const res = await deps.call("suggest");
  if (!res.ok) return res.error === "locked" ? LOCKED : FALLBACK;
  if (!res.result.unlocked) return LOCKED;
  const userName = strOrNull(isObject(options.user) ? options.user.name : null);
  const target = pickLogin(res.result.items, userName);
  const choice = await deps.prompt.ask(createView(rpId, userName, target));
  if (choice !== SAVE && choice !== SAVE_NEW) return choiceOutcome(choice);
  const itemId = choice === SAVE ? target?.id : undefined;
  const made = await deps.call(
    "passkey_create",
    itemId ? { options, item_id: itemId } : { options },
  );
  return finish(deps, "create", rpId, made);
}

async function getOnce(deps: FlowDeps, rpId: string, options: WebAuthnJson): Promise<Step> {
  const res = await deps.call("passkey_list", { rp_id: rpId });
  if (!res.ok) return res.error === "locked" ? LOCKED : FALLBACK;
  const accounts = allowedAccounts(res.result.items, options.allowCredentials);
  if (!accounts.length) return FALLBACK;
  const choice = await deps.prompt.ask(getView(rpId, accounts));
  const account = accounts[accountIndex(choice)];
  if (!account) return choiceOutcome(choice);
  const signed = await deps.call("passkey_get", { options, credential_id: account.credential_id });
  return finish(deps, "get", rpId, signed);
}

/** Locked desktop: offer to open rs-pass; retry on unlock or "Try again". */
async function unlockRound(deps: FlowDeps, rpId: string): Promise<Outcome | typeof RETRY> {
  const first = await deps.prompt.ask(lockedView(rpId));
  if (first !== UNLOCK) return choiceOutcome(first);
  const unlocked = deps.waitUnlocked().then(() => RETRY);
  await deps.call("open_app");
  const next = await Promise.race([deps.prompt.ask(waitingView()), unlocked]);
  return next === RETRY ? RETRY : choiceOutcome(next);
}

export async function runPasskeyRequest(
  deps: FlowDeps,
  op: PageOp,
  options: WebAuthnJson,
): Promise<Outcome> {
  const rpId = rpIdFor(op, options, deps.host);
  if (!rpId) return FALLBACK;
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const step =
      op === "create" ? await createOnce(deps, rpId, options) : await getOnce(deps, rpId, options);
    if (step !== LOCKED) return step;
    const unlock = await unlockRound(deps, rpId);
    if (unlock !== RETRY) return unlock;
  }
  return FALLBACK;
}
