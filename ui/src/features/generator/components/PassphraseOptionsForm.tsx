import { Trans, useLingui } from "@lingui/react/macro";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import { useGeneratorOptions } from "../stores/options";

export function PassphraseOptionsForm() {
  const { t } = useLingui();
  const { passphrase, setPassphrase } = useGeneratorOptions();
  const { words } = passphrase;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-2">
        <Label id="pp-words">
          <Trans>Words: {words}</Trans>
        </Label>
        <Slider
          aria-labelledby="pp-words"
          min={3}
          max={12}
          value={[passphrase.words]}
          onValueChange={(v) => setPassphrase({ words: Array.isArray(v) ? (v[0] ?? 5) : v })}
        />
      </div>
      <Label className="flex items-center justify-between gap-4 font-normal">
        {t`Separator`}
        <Input
          className="w-16 text-center font-mono"
          maxLength={3}
          value={passphrase.separator}
          onChange={(e) => setPassphrase({ separator: e.target.value })}
        />
      </Label>
      <Label className="flex items-center justify-between font-normal">
        {t`Capitalize words`}
        <Switch
          checked={passphrase.capitalize}
          onCheckedChange={(capitalize) => setPassphrase({ capitalize })}
        />
      </Label>
    </div>
  );
}
