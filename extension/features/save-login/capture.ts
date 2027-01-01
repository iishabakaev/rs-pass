/** Username and password of a submitted form; never for forms without a filled password. */

import { consumeUserValue, markUserValue } from "@/lib/forms/user-values";

interface Captured {
  username: string;
  password: string;
}

const TEXT_TYPES = new Set(["text", "email", "tel"]);

const tokens = (el: HTMLInputElement): string[] =>
  (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);

function visible(el: HTMLInputElement): boolean {
  if (el.disabled || el.type === "hidden" || el.closest("[hidden], [aria-hidden='true']")) {
    return false;
  }
  const style = el.ownerDocument.defaultView?.getComputedStyle(el);
  return style?.display !== "none" && style?.visibility !== "hidden";
}

/** Signup and change forms: the new password; login forms: the only one. */
function pickPassword(passwords: HTMLInputElement[]): HTMLInputElement | null {
  const filled = passwords.filter((p) => p.value);
  return filled.find((p) => tokens(p).includes("new-password")) ?? filled.at(-1) ?? null;
}

function pickUsername(inputs: HTMLInputElement[], password: HTMLInputElement): string {
  const hinted = inputs.find(
    (i) => i.value && (tokens(i).includes("username") || tokens(i).includes("email")),
  );
  if (hinted) return hinted.value.trim();
  const before = inputs.slice(0, inputs.indexOf(password));
  return before.findLast((i) => TEXT_TYPES.has(i.type) && i.value)?.value.trim() ?? "";
}

function capture(scope: ParentNode): (Captured & { field: HTMLInputElement }) | null {
  const inputs = [...scope.querySelectorAll("input")].filter(visible);
  const field = pickPassword(inputs.filter((i) => i.type === "password"));
  if (!field) return null;
  return { username: pickUsername(inputs, field), password: field.value, field };
}

/** Credentials in `scope` (the submitted form, or the document for form-less pages). */
export function captureLogin(scope: ParentNode): Captured | null {
  const c = capture(scope);
  return c && { username: c.username, password: c.password };
}

const isSubmitButton = (el: Element | null): el is HTMLElement =>
  !!el &&
  (el.matches("button:not([type]), button[type=submit], input[type=submit]") ||
    (el.matches("button, [role=button]") &&
      /log|sign|submit|continue|next/i.test(el.textContent ?? "")));

/**
 * Calls `onSubmit` with the credentials of a form when it is submitted: native submit, a
 * click on a submit-like button (pages that submit by script), or Enter in a password field.
 * Only a password the user entered (trusted `input`) and did not change by script since is
 * reported: otherwise a page could set guesses and submit itself, and the prompt appearing or not
 * would tell it whether a guess equals the stored password. `isUser` is a fake in tests.
 */
export function watchSubmits(
  doc: Document,
  onSubmit: (c: Captured) => void,
  isUser: (e: Event) => boolean = (e) => e.isTrusted,
): () => void {
  const report = (scope: ParentNode | null) => {
    const c = capture(scope ?? doc);
    if (!c || !consumeUserValue(c.field)) return;
    onSubmit({ username: c.username, password: c.password });
  };
  // Any input: "show password" toggles make the field `type=text` while the user types.
  const onInput = (e: Event) => {
    if (e.target instanceof HTMLInputElement && isUser(e)) markUserValue(e.target, e.target.value);
  };
  const onFormSubmit = (e: Event) => {
    if (isUser(e)) report(e.target as HTMLFormElement);
  };
  const onClick = (e: MouseEvent) => {
    const button = (e.target as Element | null)?.closest("button, input, [role=button]") ?? null;
    if (isUser(e) && isSubmitButton(button)) report(button.closest("form"));
  };
  const onKey = (e: KeyboardEvent) => {
    const el = e.target as HTMLInputElement | null;
    if (!isUser(e) || e.key !== "Enter") return;
    if (el?.tagName === "INPUT" && el.type === "password") report(el.form);
  };
  doc.addEventListener("input", onInput, true);
  doc.addEventListener("submit", onFormSubmit, true);
  doc.addEventListener("click", onClick, true);
  doc.addEventListener("keydown", onKey, true);
  return () => {
    doc.removeEventListener("input", onInput, true);
    doc.removeEventListener("submit", onFormSubmit, true);
    doc.removeEventListener("click", onClick, true);
    doc.removeEventListener("keydown", onKey, true);
  };
}
