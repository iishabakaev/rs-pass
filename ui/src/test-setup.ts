import { webcrypto } from "node:crypto";
import { i18n } from "@lingui/core";

i18n.loadAndActivate({ locale: "en", messages: {} });

// jsdom has no `matchMedia`: a wide window that never changes (desktop layout, light theme).
if (typeof globalThis.matchMedia !== "function") {
  globalThis.matchMedia = (media: string) =>
    ({
      media,
      matches: media.includes("min-width"),
      onchange: null,
      addEventListener: () => {},
      removeEventListener: () => {},
      addListener: () => {},
      removeListener: () => {},
      dispatchEvent: () => false,
    }) satisfies MediaQueryList;
}

// The vmThreads pool gives jsdom no Web Crypto; the mock TOTP needs `crypto.subtle`.
if (!globalThis.crypto?.subtle) Object.defineProperty(globalThis, "crypto", { value: webcrypto });
