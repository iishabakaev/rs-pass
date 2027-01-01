import type { Credentials } from "@/lib/bridge/protocol";
import type { LoginFields } from "./detect";

/** Sets a value the way typing would, so React/Vue controlled inputs see it. */
export function setInputValue(el: HTMLInputElement, value: string): void {
  const proto =
    el.ownerDocument.defaultView?.HTMLInputElement.prototype ?? HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  if (setter) setter.call(el, value);
  else el.value = value;
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true }));
}

/** Writes the non-null credentials into matching fields; true if anything was filled. */
export function fillLogin(fields: LoginFields, credentials: Credentials): boolean {
  let filled = false;
  for (const role of ["username", "password", "totp"] as const) {
    const el = fields[role];
    const value = credentials[role];
    if (el && value !== null) {
      setInputValue(el, value);
      filled = true;
    }
  }
  return filled;
}
