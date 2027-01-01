import { Trans, useLingui } from "@lingui/react/macro";
import { KeyboardIcon } from "lucide-react";
import { useId } from "react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { DEFAULT_QUICK_SHORTCUT, formatAccelerator, type KeyPlatform } from "@/lib/shortcuts";
import { useQuickShortcut } from "../hooks/useQuickShortcut";
import type { useShortcutRecorder } from "../hooks/useShortcutRecorder";

/** Settings → Quick Access (desktop): on/off, the combination in OS notation, Record, Reset. */
export function QuickShortcutSetting() {
  const { platform, stored, save, recorder, shown } = useQuickShortcut();
  const labelId = useId();
  const hintId = useId();

  return (
    <div className="flex flex-col gap-2 text-sm">
      <div className="flex items-center justify-between gap-6">
        <p id={labelId} className="font-medium">
          <Trans>Quick Access shortcut</Trans>
        </p>
        <Switch
          aria-labelledby={labelId}
          checked={!!stored}
          disabled={stored === undefined || save.isPending}
          onCheckedChange={(on) => save.mutate(on ? DEFAULT_QUICK_SHORTCUT : null)}
        />
      </div>
      {stored && (
        <div className="flex flex-wrap items-center gap-2">
          <kbd className="min-w-20 rounded-md border bg-muted px-2 py-1 text-center font-mono">
            {shown ? formatAccelerator(shown, platform) : "…"}
          </kbd>
          <Button
            variant="outline"
            size="sm"
            aria-pressed={recorder.recording}
            aria-describedby={hintId}
            disabled={save.isPending}
            onClick={recorder.recording ? recorder.cancel : recorder.start}
          >
            <KeyboardIcon />
            {recorder.recording ? <Trans>Press keys…</Trans> : <Trans>Record</Trans>}
          </Button>
          {stored !== DEFAULT_QUICK_SHORTCUT && (
            <Button variant="ghost" size="sm" onClick={() => save.mutate(DEFAULT_QUICK_SHORTCUT)}>
              <Trans>Reset to default</Trans>
            </Button>
          )}
        </div>
      )}
      <RecorderHint id={hintId} platform={platform} recorder={recorder} />
    </div>
  );
}

interface RecorderHintProps {
  id: string;
  platform: KeyPlatform;
  recorder: ReturnType<typeof useShortcutRecorder>;
}

function RecorderHint({ id, platform, recorder }: RecorderHintProps) {
  const { t } = useLingui();
  return (
    <p id={id} aria-live="polite" className="text-xs text-muted-foreground">
      {recorder.needsModifier
        ? platform === "mac"
          ? t`Hold ⌘, ⌥, ⌃ or ⇧ with the key.`
          : t`Hold Ctrl, Alt or Shift with the key.`
        : recorder.recording
          ? t`Press the new shortcut. Esc cancels.`
          : null}
    </p>
  );
}
