/**
 * Login, username-only (multi-step), signup / change-password and OTP field detection. New
 * password fields are never a login target; they get the generator (`newPasswordFields`).
 */

export interface LoginFields {
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  totp: HTMLInputElement | null;
}

export type FieldRole = keyof LoginFields;

const TEXT_TYPES = new Set(["text", "email", "tel"]);
/** Input types detection can give a role; focus on any other skips the page scan. */
const FIELD_TYPES = new Set(["text", "email", "tel", "number", "password"]);
const OTP_TYPES = new Set(["text", "tel", "number"]);
const OTP_NAME = /otp|totp|2fa|mfa|code/i;
const NOT_OTP_NAME = /zip|post|promo|coupon|country|area|captcha/i;
/** `pattern` of a digits-only field, e.g. Google's `[0-9 ]*`. */
const DIGITS_PATTERN = /^\[0-9 ?\]|^\\d/;
/** Name, id, placeholder or label of a new / repeated password. */
const NEW_PASSWORD_HINT = /new|confirm|repeat|retype|again|verify|second|neu|нов|подтвер|повтор/i;
/** Enough on its own to make a lone password field a new one ("verify", "again" also label logins). */
const LONE_NEW_PASSWORD_HINT = /new|confirm|repeat|retype|neu|нов|подтвер|повтор/i;
const CURRENT_PASSWORD_HINT = /old(?!er)|current|existing|стар|текущ/i;
const USERNAME_HINT = /user|login|e-?mail|account|identifier|ident|phone|логин|почт/i;
const NOT_USERNAME_HINT = /search|query|^q$|newsletter|subscribe|coupon|promo|captcha/i;
/** Button text of the first step of a username-first sign-in. */
const NEXT_BUTTON = /next|continue|proceed|sign\s?in|log\s?in|weiter|далее|продолж|войти/i;

const tokens = (el: HTMLInputElement): string[] =>
  (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/);

const hints = (el: HTMLInputElement): string =>
  [el.name, el.id, el.placeholder, el.getAttribute("aria-label")].filter(Boolean).join(" ");

export const isFieldType = (el: HTMLInputElement): boolean => FIELD_TYPES.has(el.type);

function isVisible(el: HTMLInputElement): boolean {
  if (typeof el.checkVisibility === "function") {
    return el.checkVisibility({ visibilityProperty: true });
  }
  const style = el.ownerDocument.defaultView?.getComputedStyle(el);
  return style?.display !== "none" && style?.visibility !== "hidden";
}

function isUsable(el: HTMLInputElement): boolean {
  if (el.disabled || el.readOnly || el.type === "hidden") return false;
  if (el.closest("[hidden], [aria-hidden='true']")) return false;
  return isVisible(el);
}

function isTotpField(el: HTMLInputElement): boolean {
  if (!OTP_TYPES.has(el.type)) return false;
  if (tokens(el).includes("one-time-code")) return true;
  const name = `${el.name} ${el.id}`;
  if (!OTP_NAME.test(name) || NOT_OTP_NAME.test(name)) return false;
  const max = el.maxLength;
  const numeric =
    el.inputMode === "numeric" ||
    el.type === "tel" ||
    el.type === "number" ||
    DIGITS_PATTERN.test(el.pattern);
  return numeric || (max >= 6 && max <= 8);
}

/**
 * Signup and change-password fields: `autocomplete="new-password"`, else named like a new or
 * repeated password (with the fields beside it), or beside a current password; without any
 * hints two fields = new + confirm, three = current + two.
 */
function pickNewPasswords(passwords: HTMLInputElement[]): HTMLInputElement[] {
  const current = (p: HTMLInputElement) =>
    tokens(p).includes("current-password") || CURRENT_PASSWORD_HINT.test(hints(p));
  const hinted = passwords.filter((p) => tokens(p).includes("new-password"));
  if (hinted.length) return hinted;
  const [lone] = passwords;
  if (passwords.length === 1 && lone) {
    return !current(lone) && LONE_NEW_PASSWORD_HINT.test(hints(lone)) ? [lone] : [];
  }
  const rest = passwords.filter((p) => !current(p));
  // "password" + "password_confirmation": the hint on one field makes both new.
  if (rest.some((p) => NEW_PASSWORD_HINT.test(hints(p))) || rest.length < passwords.length) {
    return rest;
  }
  if (passwords.length === 2) return passwords;
  return passwords.length === 3 ? passwords.slice(1) : [];
}

function pickPassword(passwords: HTMLInputElement[], fresh: HTMLInputElement[]) {
  const current = passwords.find((p) => tokens(p).includes("current-password"));
  if (current) return current;
  const rest = passwords.filter((p) => !fresh.includes(p));
  return rest.length === 1 ? (rest[0] ?? null) : null;
}

function isTextLike(el: HTMLInputElement): boolean {
  return TEXT_TYPES.has(el.type) && !isTotpField(el) && !tokens(el).includes("new-password");
}

function looksLikeUsername(el: HTMLInputElement): boolean {
  const t = tokens(el);
  if (t.includes("username") || t.includes("email") || t.includes("webauthn")) return true;
  if (NOT_USERNAME_HINT.test(hints(el))) return false;
  return el.type === "email" || USERNAME_HINT.test(hints(el));
}

function hasNextButton(form: HTMLFormElement): boolean {
  const buttons = form.querySelectorAll("button, input[type=submit], input[type=button]");
  return [...buttons].some((b) =>
    NEXT_BUTTON.test(b instanceof HTMLInputElement ? b.value : (b.textContent ?? "")),
  );
}

/** First step of a username-first sign-in: a hinted field, or a form's single text field. */
function pickUsernameOnly(inputs: HTMLInputElement[], scope: ParentNode) {
  const texts = inputs.filter(isTextLike);
  const hinted = texts.find(looksLikeUsername);
  if (hinted) return hinted;
  const [only] = texts;
  const single = texts.length === 1 && only && !NOT_USERNAME_HINT.test(hints(only));
  return single && scope instanceof HTMLFormElement && hasNextButton(scope) ? only : null;
}

function pickUsername(inputs: HTMLInputElement[], password: HTMLInputElement) {
  const hinted = inputs.find((i) => tokens(i).includes("username"));
  if (hinted) return hinted;
  return inputs.slice(0, inputs.indexOf(password)).findLast(isTextLike) ?? null;
}

const usableInputs = (scope: ParentNode) => [...scope.querySelectorAll("input")].filter(isUsable);
const passwordsOf = (inputs: HTMLInputElement[]) => inputs.filter((i) => i.type === "password");

/** One pass over a form (or the whole document for form-less pages). */
export interface Scan {
  /** Usable inputs at scan time. */
  inputs: ReadonlySet<HTMLInputElement>;
  login: LoginFields | null;
  /** New password fields; empty if there are none. */
  fresh: HTMLInputElement[];
}

function loginFieldsOf(inputs: HTMLInputElement[], scope: ParentNode): LoginFields | null {
  const passwords = passwordsOf(inputs);
  const password = pickPassword(passwords, pickNewPasswords(passwords));
  let username: HTMLInputElement | null = null;
  if (password) username = pickUsername(inputs, password);
  else if (!passwords.length) username = pickUsernameOnly(inputs, scope);
  const totp = inputs.find(isTotpField) ?? null;
  if (!username && !password && !totp) return null;
  return { username, password, totp };
}

export function scanScope(scope: ParentNode): Scan {
  const inputs = usableInputs(scope);
  return {
    inputs: new Set(inputs),
    login: loginFieldsOf(inputs, scope),
    fresh: pickNewPasswords(passwordsOf(inputs)),
  };
}

/** The form `el` belongs to, else its document. */
export const scopeOf = (el: HTMLInputElement): ParentNode => el.form ?? el.ownerDocument;

/** New password fields of a signup or change-password form; empty if there are none. */
function newPasswordFields(scope: ParentNode): HTMLInputElement[] {
  return pickNewPasswords(passwordsOf(usableInputs(scope)));
}

/** Fields of one form (or of the whole document for form-less pages); `null` if none fillable. */
export function detectLoginFields(scope: ParentNode): LoginFields | null {
  return loginFieldsOf(usableInputs(scope), scope);
}

/** Role of a focused input and its sibling fields, or `null` if it is not a login field. */
export function fieldsForInput(
  el: HTMLInputElement,
  scan: Scan = scanScope(scopeOf(el)),
): { role: FieldRole; fields: LoginFields } | null {
  const fields = scan.login;
  if (!fields) return null;
  const role = (Object.keys(fields) as FieldRole[]).find((k) => fields[k] === el);
  return role ? { role, fields } : null;
}

/** The new password fields `el` belongs to (it and its confirm field), or `null`. */
export function newPasswordGroup(
  el: HTMLInputElement,
  scan: Scan = scanScope(scopeOf(el)),
): HTMLInputElement[] | null {
  return scan.fresh.includes(el) ? scan.fresh : null;
}

/** Fill target for a popup fill: the focused login form, else the first one on the page. */
export function findFillTarget(doc: Document): LoginFields | null {
  const active = doc.activeElement;
  if (active?.tagName === "INPUT") {
    const hit = fieldsForInput(active as HTMLInputElement);
    if (hit) return hit.fields;
  }
  for (const form of doc.forms) {
    const fields = detectLoginFields(form);
    if (fields) return fields;
  }
  return detectLoginFields(doc);
}

/** Generator target: the focused new password group, else the first one on the page. */
export function findNewPasswordTarget(doc: Document): HTMLInputElement[] {
  const active = doc.activeElement;
  if (active instanceof HTMLInputElement) {
    const group = newPasswordGroup(active);
    if (group) return group;
  }
  for (const form of doc.forms) {
    const group = newPasswordFields(form);
    if (group.length) return group;
  }
  return newPasswordFields(doc);
}
