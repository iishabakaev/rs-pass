import { callBridge } from "@/lib/bridge/call";
import type { Result } from "@/lib/bridge/protocol";
import { setInputValue } from "@/lib/forms/fill";
import { markUserValue } from "@/lib/forms/user-values";

/**
 * Fills one new password from the desktop generator into `fields` (new + confirm). Only on the
 * user's choice; the value counts as entered by the user, so the save prompt offers it. It is
 * kept nowhere else.
 */
export async function generateInto(fields: HTMLInputElement[]): Promise<boolean> {
  if (!fields.length) return false;
  const res = await callBridge("generate", {});
  const password = res.ok ? (res.result as Result<"generate">)?.password : undefined;
  if (!password) return false;
  for (const el of fields) {
    setInputValue(el, password);
    markUserValue(el, password);
  }
  return true;
}
