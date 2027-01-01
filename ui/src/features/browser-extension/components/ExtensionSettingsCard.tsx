import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { ExtensionSettings } from "@/lib/backend";
import { useExtensionSettings, useInstallHost, useUnpair } from "../api/extension";
import { InstallExtensionSteps } from "./InstallExtensionSteps";

export function ExtensionSettingsCard() {
  const { t } = useLingui();
  const { data: settings, error } = useExtensionSettings();
  const install = useInstallHost();
  const unpair = useUnpair();
  const canInstall = Boolean(settings?.supported && settings.host_found);
  const families = [
    {
      family: "chromium" as const,
      label: t`Chrome, Edge, Brave, Arc, Vivaldi, Yandex and other Chromium browsers`,
      on: settings?.chromium,
    },
    { family: "firefox" as const, label: t`Firefox`, on: settings?.firefox },
  ];

  return (
    <Section
      title={<Trans>Browser extension</Trans>}
      description={
        <Trans>
          A paired browser can show matching logins while this app is locked if suggestions are
          enabled. Unlock to fill or copy.
        </Trans>
      }
    >
      <SectionContent>
        <ErrorText error={error ?? install.error ?? unpair.error} />
        {settings && <BridgeStatus settings={settings} />}
        {families.map(({ family, label, on }) => (
          <Label key={family} className="flex items-center justify-between font-normal">
            {label}
            <Switch
              checked={Boolean(on)}
              disabled={!canInstall || install.isPending}
              onCheckedChange={(enabled) => install.mutate({ family, enabled })}
            />
          </Label>
        ))}
        {settings?.chromium && <InstallExtensionSteps family="chromium" />}
        {settings?.firefox && <InstallExtensionSteps family="firefox" />}
        {settings && settings.paired.length > 0 && (
          <PairedExtensionList paired={settings.paired} onRemove={(id) => unpair.mutate(id)} />
        )}
      </SectionContent>
    </Section>
  );
}

function BridgeStatus({ settings }: { settings: ExtensionSettings }) {
  return (
    <>
      {!settings.supported && (
        <p className="text-sm text-muted-foreground">
          <Trans>Not available on this system yet.</Trans>
        </p>
      )}
      {settings.bridge_failed && (
        <p role="alert" className="text-sm text-destructive">
          <Trans>
            The connection for the browser extension could not start. Restart rs-pass; if this keeps
            happening, report it.
          </Trans>
        </p>
      )}
      {settings.supported && !settings.host_found && (
        <p className="text-sm text-muted-foreground">
          <Trans>The browser bridge is missing from this installation.</Trans>
        </p>
      )}
    </>
  );
}

interface PairedExtensionListProps {
  paired: ExtensionSettings["paired"];
  onRemove: (id: string) => void;
}

function PairedExtensionList({ paired, onRemove }: PairedExtensionListProps) {
  const { i18n } = useLingui();
  return (
    <Section title={<Trans>Paired extensions</Trans>} level={3} as="ul">
      {paired.map((p) => {
        const since = i18n.date(p.paired_at, { dateStyle: "medium" });
        return (
          <li key={p.id} className="flex items-center gap-3 px-3 py-2 text-sm">
            <span className="min-w-0 flex-1">
              <span className="block font-medium capitalize">{p.browser}</span>
              <span className="block truncate font-mono text-xs text-muted-foreground">
                {p.origin}
              </span>
              <span className="block text-xs text-muted-foreground">
                <Trans>Paired {since}</Trans>
              </span>
            </span>
            <Button variant="ghost" size="sm" onClick={() => onRemove(p.id)}>
              <Trans>Remove</Trans>
            </Button>
          </li>
        );
      })}
    </Section>
  );
}
