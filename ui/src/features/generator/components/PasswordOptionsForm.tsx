import { Trans, useLingui } from "@lingui/react/macro";
import { Label } from "@/components/ui/label";
import { Slider } from "@/components/ui/slider";
import { Switch } from "@/components/ui/switch";
import type { PasswordOptions } from "@/lib/backend";
import { useGeneratorOptions } from "../stores/options";

type Toggle = keyof Omit<PasswordOptions, "length">;

export function PasswordOptionsForm() {
  const { t } = useLingui();
  const { password, setPassword } = useGeneratorOptions();
  const toggles: [Toggle, string][] = [
    ["lowercase", t`Lowercase (a–z)`],
    ["uppercase", t`Uppercase (A–Z)`],
    ["digits", t`Digits (0–9)`],
    ["symbols", t`Symbols (!@#…)`],
    ["avoid_ambiguous", t`Avoid ambiguous (l, 1, O, 0)`],
  ];
  const { length } = password;
  const enabledSets = toggles.filter(([k]) => k !== "avoid_ambiguous" && password[k]).length;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-2">
        <Label id="pw-length">
          <Trans>Length: {length}</Trans>
        </Label>
        <Slider
          aria-labelledby="pw-length"
          min={8}
          max={128}
          value={[password.length]}
          onValueChange={(v) => setPassword({ length: Array.isArray(v) ? (v[0] ?? 20) : v })}
        />
      </div>
      {toggles.map(([key, label]) => (
        <Label key={key} className="flex items-center justify-between font-normal">
          {label}
          <Switch
            checked={password[key]}
            disabled={key !== "avoid_ambiguous" && password[key] && enabledSets === 1}
            onCheckedChange={(checked) => setPassword({ [key]: checked })}
          />
        </Label>
      ))}
    </div>
  );
}
