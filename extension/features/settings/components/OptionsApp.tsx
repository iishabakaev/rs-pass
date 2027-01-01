import { Trans, useLingui } from "@lingui/react/macro";
import { Label } from "@ui/components/ui/label";
import { Switch } from "@ui/components/ui/switch";
import { useOptions } from "../hooks/useOptions";

export function OptionsApp() {
  const { t } = useLingui();
  const { settings, update, shortcut } = useOptions();
  return (
    <main className="flex max-w-xl flex-col gap-4 p-4 text-sm">
      <h1 className="font-semibold text-base">
        <Trans>rs-pass options</Trans>
      </h1>
      <div className="flex items-start gap-3">
        <Switch
          id="copy-totp"
          aria-describedby="copy-totp-description"
          className="data-unchecked:border-muted-foreground"
          checked={settings.copyTotpAfterFill}
          onCheckedChange={(on) => update({ copyTotpAfterFill: on })}
        />
        <div className="flex flex-col gap-1">
          <Label htmlFor="copy-totp">
            <Trans>Copy the one-time code after filling a login</Trans>
          </Label>
          <p id="copy-totp-description" className="text-muted-foreground">
            <Trans>
              The desktop app copies it when the page has no code field; the clipboard clears
              itself.
            </Trans>
          </p>
        </div>
      </div>
      <section aria-label={t`Keyboard shortcut`} className="flex flex-col gap-1">
        <h2 className="font-medium">
          <Trans>Keyboard shortcut</Trans>
        </h2>
        <p>
          {shortcut ? (
            <Trans>Fill login: {shortcut}</Trans>
          ) : (
            <Trans>Fill login: no shortcut set.</Trans>
          )}
        </p>
        <p className="text-muted-foreground">
          <Trans>Change it in your browser's settings for extension shortcuts.</Trans>
        </p>
      </section>
    </main>
  );
}
