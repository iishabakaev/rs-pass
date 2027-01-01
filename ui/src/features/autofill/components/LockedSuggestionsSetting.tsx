import { Trans } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { Switch } from "@/components/ui/switch";
import { useAutofillInfo, useSetSuggestLocked } from "../api/autofill";
import { LockedVaults } from "./LockedVaults";

export function LockedSuggestionsSetting() {
  const { data: info, error } = useAutofillInfo();
  const suggest = useSetSuggestLocked();

  return (
    <div className="flex flex-col gap-3 px-4 py-3">
      <ErrorText error={error ?? suggest.error} />
      <div className="flex items-center justify-between gap-6">
        <div className="min-w-0">
          <p id="suggest-only-unlocked" className="text-sm font-medium">
            <Trans>Suggest only when unlocked</Trans>
          </p>
          <p id="suggest-only-unlocked-description" className="text-xs text-muted-foreground">
            <Trans>
              When off, the browser extension can show matching login titles, usernames and websites
              before unlock. Filling still requires unlock. This device only.
            </Trans>
          </p>
        </div>
        <Switch
          aria-labelledby="suggest-only-unlocked"
          aria-describedby="suggest-only-unlocked-description"
          checked={info ? !info.suggest_locked : false}
          disabled={!info || suggest.isPending}
          onCheckedChange={(onlyUnlocked) => suggest.mutate(!onlyUnlocked)}
        />
      </div>
      {info?.suggest_locked && <LockedVaults />}
    </div>
  );
}
