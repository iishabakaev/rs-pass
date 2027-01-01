import "./style.css";
import { I18nProvider } from "@lingui/react";
import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createPopupQueryClient } from "@/features/popup/api/bridge-queries";
import { PopupApp } from "@/features/popup/components/PopupApp";
import { activateLocale, i18n } from "@/lib/i18n";

const queryClient = createPopupQueryClient();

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
      <QueryClientProvider client={queryClient}>
        <PopupApp />
      </QueryClientProvider>
    </I18nProvider>
  </StrictMode>,
);
