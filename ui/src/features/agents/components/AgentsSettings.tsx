import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { OptionSelect } from "@/components/OptionSelect";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { AgentSettings } from "@/lib/backend";
import { useVaultList } from "@/lib/vaults";
import { useAgentSettings, useSetAgentSettings } from "../api/agents";
import { AgentLog } from "./AgentLog";
import { McpSetup } from "./McpSetup";

/** Settings → AI agents (docs/product/ai-agents.md): device switch, vault allow-list, how long
 * "Allow this command" lasts, and the use log. */
export function AgentsSettings() {
  const { data: settings, error } = useAgentSettings();
  const set = useSetAgentSettings();
  // One change at a time: each sends the whole setting, so a second one built on stale data
  // would undo the first (a vault just removed allowed again).
  const busy = !settings || set.isPending;
  const change = (next: Partial<AgentSettings>) =>
    settings && !set.isPending && set.mutate({ ...settings, ...next });

  return (
    <>
      <Section
        title={<Trans>AI agents</Trans>}
        description={
          <Trans>
            Agents can search selected vaults while unlocked. Using a secret requires your approval.
            You can allow the same command to run again until its approval expires or rs-pass locks.
          </Trans>
        }
      >
        <SectionContent>
          <ErrorText error={error ?? set.error} />
          {settings?.bridge_failed && (
            <p role="alert" className="text-sm text-destructive">
              <Trans>The connection for AI agents could not start. Restart rs-pass.</Trans>
            </p>
          )}
          <Label className="flex items-center justify-between font-normal">
            <Trans>Allow AI agents on this device</Trans>
            <Switch
              checked={Boolean(settings?.enabled)}
              disabled={busy}
              onCheckedChange={(enabled) => change({ enabled })}
            />
          </Label>
          {settings?.enabled && (
            <>
              <VaultAllowList
                settings={settings}
                disabled={busy}
                onChange={(vaults) => change({ vaults })}
              />
              <ApprovalLength
                settings={settings}
                onChange={(m) => change({ approval_minutes: m })}
              />
              <McpSetup />
            </>
          )}
        </SectionContent>
      </Section>
      {settings?.enabled && <AgentLog />}
    </>
  );
}

function VaultAllowList({
  settings,
  disabled,
  onChange,
}: {
  settings: AgentSettings;
  disabled: boolean;
  onChange: (vaults: string[]) => void;
}) {
  const vaults = useVaultList();
  const allowed = new Set(settings.vaults);
  const toggle = (id: string, on: boolean) =>
    onChange(on ? [...settings.vaults, id] : settings.vaults.filter((v) => v !== id));
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="text-sm font-medium">
        <Trans>Vaults agents may use</Trans>
      </legend>
      <p className="text-xs text-muted-foreground">
        <Trans>
          A vault of its own for agents (Settings → Vaults) keeps everything else out of their
          reach.
        </Trans>
      </p>
      {vaults.map((v) => (
        <Label key={v.id} className="flex items-center gap-2 font-normal">
          <Checkbox
            checked={allowed.has(v.id)}
            disabled={disabled}
            onCheckedChange={(on) => toggle(v.id, on === true)}
          />
          {v.name}
        </Label>
      ))}
    </fieldset>
  );
}

function ApprovalLength({
  settings,
  onChange,
}: {
  settings: AgentSettings;
  onChange: (minutes: number) => void;
}) {
  const { t } = useLingui();
  return (
    <div className="flex items-center justify-between gap-6">
      <div className="min-w-0">
        <p id="agent-approval" className="text-sm font-medium">
          <Trans>“Allow this command” lasts</Trans>
        </p>
        <p className="text-xs text-muted-foreground">
          <Trans>
            Only this command and folder, with the same fields sent to the same variables or file,
            in this agent process. Ends when the vault locks.
          </Trans>
        </p>
      </div>
      <div className="flex w-36 shrink-0 justify-end md:w-44">
        <OptionSelect
          labelledBy="agent-approval"
          value={settings.approval_minutes}
          options={settings.minute_choices.map((m) => ({ value: m, label: t`${m} min` }))}
          onChange={onChange}
        />
      </div>
    </div>
  );
}
