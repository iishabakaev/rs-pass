import "./style.css";
import { I18nProvider } from "@lingui/react";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { OptionsApp } from "@/features/settings/components/OptionsApp";
import { activateLocale, i18n } from "@/lib/i18n";

document.documentElement.lang = activateLocale();
document.documentElement.classList.toggle(
  "dark",
  matchMedia("(prefers-color-scheme: dark)").matches,
);

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

createRoot(root).render(
  <StrictMode>
    <I18nProvider i18n={i18n}>
      <OptionsApp />
    </I18nProvider>
  </StrictMode>,
);
