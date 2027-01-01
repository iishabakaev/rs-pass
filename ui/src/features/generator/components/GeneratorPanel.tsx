import { Trans, useLingui } from "@lingui/react/macro";
import { CheckIcon, CopyIcon, RefreshCwIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useClipboard } from "@/lib/clipboard";
import { useRememberGenerated } from "../api/history";
import { useGeneratedValue } from "../hooks/useGeneratedValue";
import { type GeneratorMode, useGeneratorOptions } from "../stores/options";
import { PassphraseOptionsForm } from "./PassphraseOptionsForm";
import { PasswordOptionsForm } from "./PasswordOptionsForm";
import { StrengthMeter } from "./StrengthMeter";

export function GeneratorPanel({ onUse }: { onUse?: (value: string) => void }) {
  const { t } = useLingui();
  const { mode, setMode } = useGeneratorOptions();
  const { output, read, apply, flush, ready, entropyBits, error, regenerate } = useGeneratedValue();
  const { copyValue } = useClipboard();
  const rememberGenerated = useRememberGenerated();

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <output
          ref={output}
          aria-live="polite"
          aria-label={t`Generated value`}
          className="min-h-12 rounded-lg border bg-muted px-3 py-3 font-mono text-lg break-all"
        />
        <StrengthMeter password={entropyBits === undefined ? "" : read} entropyBits={entropyBits} />
      </div>
      <GeneratedValueActions
        ready={ready}
        onRegenerate={regenerate}
        onCopy={() => {
          const value = read();
          if (!value) return;
          void flush();
          copyValue(value);
          rememberGenerated(value);
        }}
        onUse={
          onUse &&
          (() =>
            void apply((value) => {
              rememberGenerated(value);
              onUse(value);
            }))
        }
      />
      <ErrorText error={error} />
      <GeneratorModeTabs mode={mode} onModeChange={setMode} />
    </div>
  );
}

interface GeneratedValueActionsProps {
  ready: boolean;
  onRegenerate: () => void;
  onCopy: () => void;
  /** Absent: Copy is the primary action and there is no Use. */
  onUse?: () => void;
}

function GeneratedValueActions({ ready, onRegenerate, onCopy, onUse }: GeneratedValueActionsProps) {
  return (
    <div className="flex flex-wrap gap-2">
      <Button variant="ghost" onClick={onRegenerate}>
        <RefreshCwIcon />
        <Trans>Regenerate</Trans>
      </Button>
      <Button variant={onUse ? "outline" : "default"} onClick={onCopy} disabled={!ready}>
        <CopyIcon />
        <Trans>Copy</Trans>
      </Button>
      {onUse && (
        <Button onClick={onUse} disabled={!ready}>
          <CheckIcon />
          <Trans>Use</Trans>
        </Button>
      )}
    </div>
  );
}

function GeneratorModeTabs({
  mode,
  onModeChange,
}: {
  mode: GeneratorMode;
  onModeChange: (mode: GeneratorMode) => void;
}) {
  return (
    <Tabs value={mode} onValueChange={(v) => onModeChange(v as GeneratorMode)}>
      <TabsList className="w-full">
        <TabsTrigger value="password">
          <Trans>Password</Trans>
        </TabsTrigger>
        <TabsTrigger value="passphrase">
          <Trans>Passphrase</Trans>
        </TabsTrigger>
      </TabsList>
      <TabsContent value="password" className="pt-4">
        <PasswordOptionsForm />
      </TabsContent>
      <TabsContent value="passphrase" className="pt-4">
        <PassphraseOptionsForm />
      </TabsContent>
    </Tabs>
  );
}
