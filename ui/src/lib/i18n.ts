import { i18n, type Messages } from "@lingui/core";
import { backend } from "./backend";

/** Endonyms: shown untranslated in the language picker. */
export const LOCALES = { en: "English", ru: "Русский" } as const;
export type Locale = keyof typeof LOCALES;

const STORAGE_KEY = "rs-pass.locale";

const isLocale = (value: unknown): value is Locale =>
  typeof value === "string" && Object.hasOwn(LOCALES, value);

const catalogs: Record<Locale, () => Promise<{ messages: Messages }>> = {
  en: () => import("../locales/en/messages.po"),
  ru: () => import("../locales/ru/messages.po"),
};

export function detectLocale(): Locale {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (isLocale(stored)) return stored;
  } catch {
    // storage unavailable: fall through to browser language
  }
  const browser = navigator.language.split("-")[0];
  return isLocale(browser) ? browser : "en";
}

export async function activateLocale(locale: Locale): Promise<void> {
  const { messages } = await catalogs[locale]();
  i18n.loadAndActivate({ locale, messages });
  document.documentElement.lang = locale;
  // Native dialogs (pairing, SSH approval) follow the UI language.
  void backend.appSetLocale(locale).catch(() => {});
  try {
    localStorage.setItem(STORAGE_KEY, locale);
  } catch {
    // preference not persisted; locale still active for this session
  }
}
