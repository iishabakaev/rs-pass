import { BackendError, type CustomHotpSource } from "../backend";
import { MAX_COUNTER, parseHotp } from "./hotp";
import { getItem, snapshot } from "./items";
import type { MockState, StoredItem } from "./state";
import { computeOtp } from "./totp";

/** Serializes preview consumers; the real implementation uses an immediate SQLite transaction. */
export function hotpConsumer(
  state: MockState,
  writable: (vault: string) => void,
  copy: (value: string) => Promise<null>,
) {
  let previous: Promise<unknown> = Promise.resolve();
  return (id: string, custom?: CustomHotpSource): Promise<null> => {
    const consume = async () => {
      if (!state.unlocked) throw new BackendError("locked");
      const item = getItem(state, id);
      writable(item.vault);
      if (item.trashed_at) throw new BackendError("not_found");
      const field = item.kind === "totp" ? "uri" : "totp";
      const selected = custom ? customField(item, custom) : null;
      const source = selected ? selected.value : (item.secrets[field] ?? "");
      const { params, counter } = parseHotp(source);
      if (counter === MAX_COUNTER) throw new BackendError("invalid_input");
      const code = await computeOtp(params, counter);
      if (!state.unlocked) throw new BackendError("locked");
      writable(item.vault);
      const latest = custom ? customField(item, custom) : null;
      if (
        getItem(state, id) !== item ||
        item.trashed_at ||
        (latest ? latest !== selected || latest.value !== source : item.secrets[field] !== source)
      ) {
        throw new BackendError("invalid_input");
      }
      snapshot(item);
      const next = source.replace(/([?&]counter=)[^&]*/, `$1${counter + 1n}`);
      if (selected) selected.value = next;
      else item.secrets[field] = next;
      item.modified = new Date().toISOString();
      state.lastUsed.set(id, Date.now());
      return copy(code);
    };
    const next = previous.then(consume, consume);
    previous = next;
    return next;
  };
}

function customField(item: StoredItem, source: CustomHotpSource) {
  const matches =
    "label" in source && source.label
      ? item.custom.filter((field) => field.label === source.label)
      : [];
  if (matches.length !== 1 || matches[0]?.kind !== "totp") throw new BackendError("not_found");
  return matches[0];
}
