/** Accelerators in Tauri global-shortcut syntax (`CmdOrCtrl+Shift+Backslash`) and their display. */

/** Same as `quick::DEFAULT_SHORTCUT` in the desktop shell. */
export const DEFAULT_QUICK_SHORTCUT = "CmdOrCtrl+Shift+Backslash";

export type KeyPlatform = "mac" | "windows" | "linux";

/** From the user agent: `navigator.platform` is deprecated and not overridable in tests. */
export function keyPlatform(userAgent = globalThis.navigator?.userAgent ?? ""): KeyPlatform {
  if (/Mac|iPhone|iPad/.test(userAgent)) return "mac";
  return /Windows/.test(userAgent) ? "windows" : "linux";
}

type Modifier = "CmdOrCtrl" | "Ctrl" | "Super" | "Alt" | "Shift";

const MODIFIERS: Record<string, Modifier> = {
  cmdorctrl: "CmdOrCtrl",
  cmdorcontrol: "CmdOrCtrl",
  commandorctrl: "CmdOrCtrl",
  commandorcontrol: "CmdOrCtrl",
  ctrl: "Ctrl",
  control: "Ctrl",
  super: "Super",
  cmd: "Super",
  command: "Super",
  alt: "Alt",
  option: "Alt",
  shift: "Shift",
};

const MAC_SYMBOLS: Record<Modifier, string> = {
  CmdOrCtrl: "⌘",
  Super: "⌘",
  Ctrl: "⌃",
  Alt: "⌥",
  Shift: "⇧",
};

const KEY_LABELS: Record<string, string> = {
  backslash: "\\",
  slash: "/",
  comma: ",",
  period: ".",
  semicolon: ";",
  quote: "'",
  bracketleft: "[",
  bracketright: "]",
  backquote: "`",
  minus: "-",
  equal: "=",
  arrowup: "↑",
  up: "↑",
  arrowdown: "↓",
  down: "↓",
  arrowleft: "←",
  left: "←",
  arrowright: "→",
  right: "→",
};

/** Keys macOS menus show as symbols. */
const MAC_KEYS: Record<string, string> = { backspace: "⌫" };

function keyLabel(key: string): string {
  const named = KEY_LABELS[key.toLowerCase()];
  if (named) return named;
  const short = /^(?:Key|Digit)(.)$/i.exec(key)?.[1] ?? key;
  return short.replace(/^./, (c) => c.toUpperCase());
}

/** As the OS shows it: `⌘⇧\` on macOS, `Ctrl+Shift+\` elsewhere. Unknown text is returned as is. */
export function formatAccelerator(accel: string, platform: KeyPlatform): string {
  const tokens = accel.split("+").map((t) => t.trim());
  const key = tokens.pop();
  const mods = tokens.flatMap((t) => MODIFIERS[t.toLowerCase()] ?? []);
  if (!key || mods.length !== tokens.length) return accel;
  if (platform === "mac")
    return (
      mods.map((m) => MAC_SYMBOLS[m]).join("") + (MAC_KEYS[key.toLowerCase()] ?? keyLabel(key))
    );
  const name = (m: Modifier) =>
    m === "CmdOrCtrl" ? "Ctrl" : m === "Super" ? (platform === "windows" ? "Win" : "Super") : m;
  return [...mods.map(name), keyLabel(key)].join("+");
}

/** `accel` as this device shows it. */
export const shortcutLabel = (accel: string): string => formatAccelerator(accel, keyPlatform());

/** Only the primary modifier of `platform` is held (⌘ on macOS, Ctrl elsewhere), plus Shift. */
export function primaryKey(
  e: Pick<KeyboardEvent, "metaKey" | "ctrlKey" | "altKey">,
  platform: KeyPlatform = keyPlatform(),
): boolean {
  const mac = platform === "mac";
  return (mac ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey) && !e.altKey;
}

const MODIFIER_CODE = /^(?:Shift|Control|Alt|Meta|OS)(?:Left|Right)?$|^(?:CapsLock|Fn|FnLock)$/;

type KeyInfo = Pick<KeyboardEvent, "code" | "metaKey" | "ctrlKey" | "altKey" | "shiftKey">;

/** Accelerator for a key press, or `null` while only modifiers are down or none is held.
 * The primary modifier (⌘ on macOS, Ctrl elsewhere) becomes `CmdOrCtrl`. */
export function acceleratorFromKey(e: KeyInfo, platform: KeyPlatform): string | null {
  if (!e.code || MODIFIER_CODE.test(e.code)) return null;
  const mac = platform === "mac";
  const mods: Modifier[] = [];
  if (mac ? e.metaKey : e.ctrlKey) mods.push("CmdOrCtrl");
  if (mac && e.ctrlKey) mods.push("Ctrl");
  if (!mac && e.metaKey) mods.push("Super");
  if (e.altKey) mods.push("Alt");
  if (e.shiftKey) mods.push("Shift");
  if (mods.length === 0) return null;
  const key = /^(?:Key|Digit)(.)$/.exec(e.code)?.[1] ?? e.code;
  return [...mods, key].join("+");
}
