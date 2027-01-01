import { i18n } from "@lingui/core";
import { I18nProvider } from "@lingui/react";
import { type QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { useTheme } from "@/features/settings/stores/theme";

export function AppProviders({
  queryClient,
  children,
}: {
  queryClient: QueryClient;
  children: ReactNode;
}) {
  const { theme } = useTheme();
  return (
    <I18nProvider i18n={i18n}>
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delay={500}>
          {children}
          <Toaster
            position="bottom-right"
            // Above the phone tab bar (3.5rem) and the home indicator.
            mobileOffset={{ bottom: "calc(4rem + env(safe-area-inset-bottom))" }}
            theme={theme}
          />
        </TooltipProvider>
      </QueryClientProvider>
    </I18nProvider>
  );
}
