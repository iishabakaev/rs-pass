import { Trans } from "@lingui/react/macro";
import { ExternalLinkIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import type { AutofillInfo } from "@/lib/backend";
import { useAutofillInfo, useOpenAutofillSettings, useSetSuggestLocked } from "../api/autofill";
import { LockedVaults } from "./LockedVaults";

function ProviderStatus({ info }: { info: AutofillInfo }) {
  if (!info.supported) return <Trans>This system version has no autofill providers.</Trans>;
  if (info.enabled)
    return <Trans>On: rs-pass fills passwords and passkeys in apps and browsers.</Trans>;
  return <Trans>Off: choose rs-pass as the autofill service in system settings.</Trans>;
}

/** Settings → Autofill on phones: OS provider status and the "Suggest while locked" setting. */
export function AutofillSettings() {
  const { data: info, error } = useAutofillInfo();
  const open = useOpenAutofillSettings();
  const suggest = useSetSuggestLocked();

  return (
    <Section title={<Trans>Autofill</Trans>} description={info && <ProviderStatus info={info} />}>
      <SectionContent>
        <ErrorText error={error ?? open.error ?? suggest.error} />
        <Button
          variant="outline"
          className="self-start"
          disabled={!info?.supported || open.isPending}
          onClick={() => open.mutate()}
        >
          <ExternalLinkIcon />
          <Trans>Open system settings</Trans>
        </Button>
        <div className="flex items-center justify-between gap-6">
          <div className="min-w-0">
            <p id="suggest-locked" className="text-sm font-medium">
              <Trans>Suggest while locked</Trans>
            </p>
            <p className="text-xs text-muted-foreground">
              <Trans>
                Matching logins show their title and username before you unlock; filling still needs
                unlock.
              </Trans>
            </p>
          </div>
          <Switch
            aria-labelledby="suggest-locked"
            checked={info?.suggest_locked ?? false}
            disabled={!info || suggest.isPending}
            onCheckedChange={(on) => suggest.mutate(on)}
          />
        </div>
        {info?.suggest_locked && <LockedVaults />}
      </SectionContent>
    </Section>
  );
}
