import { createFileRoute } from "@tanstack/react-router";
import { BreachCheckCard } from "@/features/health/components/BreachCheckCard";
import { HealthPanel } from "@/features/health/components/HealthPanel";
import { DuplicateItems } from "@/features/items/components/DuplicateItems";
import { useSettings, useUpdateSettings } from "@/features/settings/api/settings";

export const Route = createFileRoute("/health")({ component: HealthRoute });

function HealthRoute() {
  const { data: settings } = useSettings();
  const update = useUpdateSettings();
  return (
    <HealthPanel
      duplicates={<DuplicateItems />}
      breachCheck={
        <BreachCheckCard
          enabled={settings?.breach_check_enabled ?? false}
          onEnabledChange={(breach_check_enabled) =>
            settings && update.mutate({ ...settings, breach_check_enabled })
          }
        />
      }
    />
  );
}
