import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { BackendError, type VaultsJoined } from "@/lib/backend";
import { errorMessage } from "@/lib/backend-errors";

/** What a join from a folder or server did: joined, already here, other people's, failed. */
export function JoinedVaults({ result }: { result: VaultsJoined | null | undefined }) {
  const { t, i18n } = useLingui();
  if (!result) return null;
  const names = result.joined.map((v) => v.name).join(", ");
  const foreign = result?.foreign ?? 0;
  const allHere = result && result.present > 0 && result.failed.length === 0;
  return (
    <div className="flex flex-col gap-1 text-sm">
      {(names || allHere) && (
        <p role="status">
          {names ? (
            <Trans>Joined {names}</Trans>
          ) : (
            <Trans>Every vault there is already on this device.</Trans>
          )}
        </p>
      )}
      {foreign > 0 && (
        <p className="text-muted-foreground">
          <Plural
            value={foreign}
            one="# vault there belongs to someone else and is not shared with you."
            other="# vaults there belong to someone else and are not shared with you."
          />
        </p>
      )}
      {result?.failed.map((f) => {
        const vault = f.vault;
        const error = new BackendError(f.error.code, f.error.diagnostic);
        const reason = i18n._(errorMessage(error));
        return (
          <div key={vault} className="break-all">
            <ErrorText error={error} message={t`Not joined: ${vault}: ${reason}`} />
          </div>
        );
      })}
    </div>
  );
}
