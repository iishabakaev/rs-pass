import {
  type Backend,
  BackendError,
  type Generated,
  type PassphraseOptions,
  type PasswordOptions,
  type Strength,
} from "../backend";
import { pick, randomIndex } from "./random";
import type { MockState } from "./state";

const LOWER = "abcdefghijklmnopqrstuvwxyz";
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS = "0123456789";
const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/";
const AMBIGUOUS = /[Il1O0o]/g;

/** zxcvbn counts guesses in u64. */
const ZXCVBN_CAP_BITS = 64;

/** Mock-only list; the real generator uses the EFF long wordlist in Rust. */
const WORDS = (
  "acorn amber anchor apple arrow atlas badge basil beacon birch blaze bloom breeze " +
  "brick cabin canyon cedar chalk cider clover comet coral cotton crane delta drift " +
  "eagle ember fable fern flint forest galaxy garnet glacier harbor hazel honey " +
  "island ivory jasper kettle lagoon lantern lemon maple meadow mint nectar noble " +
  "oasis orbit pebble pepper pilot quartz raven river saddle spruce tango thistle " +
  "violet willow"
).split(" ");

export function generatePassword(options: PasswordOptions): Generated {
  const sets = [
    options.lowercase && LOWER,
    options.uppercase && UPPER,
    options.digits && DIGITS,
    options.symbols && SYMBOLS,
  ]
    .filter((s): s is string => Boolean(s))
    .map((s) => (options.avoid_ambiguous ? s.replace(AMBIGUOUS, "") : s));
  if (sets.length === 0 || options.length < sets.length || options.length > 256) {
    throw new BackendError("invalid_input");
  }
  const all = sets.join("");
  const chars = sets.map((s) => pick([...s]));
  while (chars.length < options.length) chars.push(pick([...all]));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j] as string, chars[i] as string];
  }
  return {
    value: chars.join(""),
    entropy_bits: Math.round(options.length * Math.log2(all.length)),
  };
}

export function generatePassphrase(options: PassphraseOptions): Generated {
  if (options.words < 3 || options.words > 20) throw new BackendError("invalid_input");
  const words = Array.from({ length: options.words }, () => {
    const word = pick(WORDS);
    return options.capitalize ? word[0]?.toUpperCase() + word.slice(1) : word;
  });
  return {
    value: words.join(options.separator),
    entropy_bits: Math.round(options.words * Math.log2(WORDS.length)),
  };
}

export function estimateStrength(password: string): Strength {
  const pool =
    (/[a-z]/.test(password) ? 26 : 0) +
    (/[A-Z]/.test(password) ? 26 : 0) +
    (/\d/.test(password) ? 10 : 0) +
    (/[^a-zA-Z\d]/.test(password) ? 33 : 0);
  const entropy = pool === 0 ? 0 : Math.round(password.length * Math.log2(pool));
  const score = entropy < 28 ? 0 : entropy < 36 ? 1 : entropy < 60 ? 2 : entropy < 100 ? 3 : 4;
  const capped = entropy >= ZXCVBN_CAP_BITS;
  return { score, entropy_bits: capped ? ZXCVBN_CAP_BITS : entropy, capped };
}

type GeneratorHistoryCommands = Pick<
  Backend,
  | "generatorHistory"
  | "generatorHistoryAdd"
  | "generatorHistoryClear"
  | "generatorHistoryCopy"
  | "generatorHistoryReveal"
>;

/** Used generated values, newest first, 50 at most (the core's device-local list); the list
 * carries metadata only, values come by id. */
export function generatorHistoryCommands(
  state: MockState,
  copy: (value: string) => Promise<null>,
): GeneratorHistoryCommands {
  let used: { id: string; value: string; at: number }[] = [];
  const unlocked = () => {
    if (!state.unlocked) throw new BackendError("locked");
  };
  const selected = (id: string) => {
    unlocked();
    const entry = used.find((u) => u.id === id);
    if (!entry) throw new BackendError("not_found");
    return entry.value;
  };
  return {
    generatorHistory: async () => {
      unlocked();
      return used.map((u, index) => ({
        id: u.id,
        index,
        at: u.at,
        length: [...u.value].length,
        score: estimateStrength(u.value).score,
      }));
    },
    generatorHistoryAdd: async (value) => {
      unlocked();
      if (!value) return null;
      const id = used.find((u) => u.value === value)?.id ?? crypto.randomUUID();
      used = [{ id, value, at: Date.now() }, ...used.filter((u) => u.value !== value)].slice(0, 50);
      return null;
    },
    generatorHistoryClear: async () => {
      unlocked();
      used = [];
      return null;
    },
    generatorHistoryCopy: async (id) => copy(selected(id)),
    generatorHistoryReveal: async (id) => selected(id),
  };
}
