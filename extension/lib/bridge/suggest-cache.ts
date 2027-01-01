import { BridgeError, type NativeClient } from "./native-client";
import type { ErrorCode, Method, Params, Result } from "./protocol";

export const SUGGEST_TTL_MS = 30_000;
const MAX_ENTRIES = 64;
/** Calls after which the desktop may match differently: every cached result is dropped. */
const INVALIDATING: readonly Method[] = [
  "fill",
  "consume_hotp",
  "consume_custom_hotp",
  "login_save",
  "passkey_create",
  "passkey_frame_create",
  "sync",
  "pair",
];

type Client = Pick<NativeClient, "request">;
type Suggest = Promise<Result<"suggest">>;

interface Entry {
  at: number;
  result: Suggest;
}

/** Page URL without the fragment: `exact`, `starts-with` and `regex` rules read the path. */
function keyOf(url: string): string {
  const hash = url.indexOf("#");
  return hash < 0 ? url : url.slice(0, hash);
}

/**
 * Client that answers `suggest` for the same page from memory for `SUGGEST_TTL_MS`: tabbing
 * through a form, the popup and the shortcut share one desktop round trip. Concurrent calls share
 * the request; errors are not kept. Holds no secret (titles and usernames only).
 */
export class SuggestCache implements Client {
  #client: Client;
  #now: () => number;
  #entries = new Map<string, Entry>();
  #generation = 0;
  #invalidated: ErrorCode = "locked";
  #unlocked: boolean | undefined;

  constructor(client: Client, now: () => number = Date.now) {
    this.#client = client;
    this.#now = now;
  }

  request<M extends Method>(method: M, params: Params<M>): Promise<Result<M>> {
    if (method === "suggest")
      return this.#suggest(params as Params<"suggest">) as Promise<Result<M>>;
    const generation = this.#generation;
    const result = this.#client.request(method, params).then(
      (value) => {
        const unpairedStatus =
          method === "status" &&
          !(value as Result<"status">).paired &&
          this.#invalidated === "not_paired";
        if (
          (method === "status" || method === "search" || method === "fill") &&
          generation !== this.#generation &&
          !unpairedStatus
        )
          throw new BridgeError(this.#invalidated);
        if (method === "status") {
          const status = value as Result<"status">;
          if (!status.paired) this.clear("not_paired");
          else if (this.#unlocked !== undefined && this.#unlocked !== status.unlocked) this.clear();
          this.#unlocked = status.unlocked;
        }
        return value;
      },
      (error: unknown) => {
        if (error instanceof BridgeError && error.code === "not_paired") this.clear("not_paired");
        throw error;
      },
    );
    if (INVALIDATING.includes(method)) {
      this.#entries.clear();
      result.then(
        () => this.#entries.clear(),
        () => this.#entries.clear(),
      );
    }
    return result;
  }

  /** On lock and unlock, and after calls that change items. */
  clear(reason: ErrorCode = "locked"): void {
    this.#generation++;
    this.#invalidated = reason;
    this.#entries.clear();
  }

  #suggest(params: Params<"suggest">): Suggest {
    const key = keyOf(params.url);
    const generation = this.#generation;
    const hit = this.#entries.get(key);
    if (hit && this.#now() - hit.at < SUGGEST_TTL_MS)
      return hit.result.then((value) => {
        if (generation !== this.#generation) throw new BridgeError(this.#invalidated);
        return value;
      });
    this.#entries.delete(key);
    const result = this.#client.request("suggest", params).then(
      (value) => {
        if (generation !== this.#generation) throw new BridgeError(this.#invalidated);
        if (this.#unlocked !== undefined && this.#unlocked !== value.unlocked) this.clear();
        this.#unlocked = value.unlocked;
        return value;
      },
      (error: unknown) => {
        if (error instanceof BridgeError && error.code === "not_paired") this.clear("not_paired");
        throw error;
      },
    );
    const entry: Entry = { at: this.#now(), result };
    entry.result.catch(() => {
      if (this.#entries.get(key) === entry) this.#entries.delete(key);
    });
    this.#entries.set(key, entry);
    if (this.#entries.size > MAX_ENTRIES) {
      const oldest = this.#entries.keys().next().value;
      if (oldest !== undefined) this.#entries.delete(oldest);
    }
    return entry.result;
  }
}
