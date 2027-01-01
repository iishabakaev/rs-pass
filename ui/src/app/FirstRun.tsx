import { Trans } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { Button } from "@/components/ui/button";
import { BiometricOffer } from "@/features/biometric/components/BiometricOffer";
import { StrengthMeter } from "@/features/generator/components/StrengthMeter";
import { JoinVaultForm } from "@/features/sync/components/JoinVaultForm";
import { setVaultStatus } from "@/features/vault/api/status";
import { CreateVaultForm } from "@/features/vault/components/CreateVaultForm";
import { useFolderSources } from "@/lib/folder-sources";

/** No local vault yet: create a new one (then offer biometric unlock) or join one. */
export function FirstRun() {
  const client = useQueryClient();
  const [joining, setJoining] = useState(false);
  // The vault exists once the kit shows: switching to "join" would hide the Secret Key for good.
  const [kitShown, setKitShown] = useState(false);
  const [offer, setOffer] = useState(false);
  const folder = useFolderSources().offered;
  const open = useCallback(() => setVaultStatus(client, "unlocked"), [client]);
  if (offer) return <BiometricOffer onDone={open} />;
  return (
    <div className="flex w-full max-w-md flex-col items-center gap-4">
      {joining ? (
        <JoinVaultForm folder={folder} onJoined={open} />
      ) : (
        <CreateVaultForm
          renderStrength={(password) => <StrengthMeter password={password} />}
          onKitShown={setKitShown}
          onDone={() => setOffer(true)}
        />
      )}
      {!kitShown && (
        <Button variant="link" onClick={() => setJoining(!joining)}>
          {joining ? (
            <Trans>Create a new vault instead</Trans>
          ) : (
            <Trans>Already use rs-pass on another device? Join existing vault</Trans>
          )}
        </Button>
      )}
    </div>
  );
}
