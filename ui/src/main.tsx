import "./index.css";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { AppProviders } from "./app/AppProviders";
import { createAppRouter } from "./app/router";
import { initTheme } from "./features/settings/stores/theme";
import { activateLocale, detectLocale } from "./lib/i18n";
import { createQueryClient } from "./lib/query-client";

initTheme();

const queryClient = createQueryClient();
const router = createAppRouter(queryClient);

await activateLocale(detectLocale());

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

createRoot(root).render(
  <StrictMode>
    <AppProviders queryClient={queryClient}>
      <RouterProvider router={router} />
    </AppProviders>
  </StrictMode>,
);
