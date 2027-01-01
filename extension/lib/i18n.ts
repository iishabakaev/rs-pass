import { i18n, type Messages } from "@lingui/core";
import { messages as en } from "@/locales/en/messages.po";
import { messages as ru } from "@/locales/ru/messages.po";

const CATALOGS: Record<string, Messages> = { en, ru };

/** Follows the browser UI language; catalogs are bundled (small, no async load in content scripts). */
export function activateLocale(language = navigator.language): string {
  const base = language.split("-")[0] ?? "en";
  const locale = Object.hasOwn(CATALOGS, base) ? base : "en";
  i18n.loadAndActivate({ locale, messages: CATALOGS[locale] ?? en });
  return locale;
}

export { i18n };
