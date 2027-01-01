import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { Input } from "@/components/ui/input";

export function SnapshotIssueFields({ emergency }: { emergency: boolean }) {
  const formId = useId();
  const isEmergency = emergency;
  return (
    <>
      <div className="grid gap-3 sm:grid-cols-2">
        <label className="space-y-1" htmlFor={`${formId}-expiry`}>
          <span>
            <Trans>Expires after (hours)</Trans>
          </span>
          <Input
            id={`${formId}-expiry`}
            name="expiry"
            type="number"
            min={1}
            max={8784}
            defaultValue={isEmergency ? 720 : 24}
            required
          />
        </label>
        {isEmergency ? (
          <label className="space-y-1" htmlFor={`${formId}-delay`}>
            <span>
              <Trans>Waiting period (hours)</Trans>
            </span>
            <Input
              id={`${formId}-delay`}
              name="delay"
              type="number"
              min={1}
              max={8783}
              defaultValue={48}
              required
            />
          </label>
        ) : (
          <label className="space-y-1" htmlFor={`${formId}-openings`}>
            <span>
              <Trans>Allowed openings</Trans>
            </span>
            <Input
              id={`${formId}-openings`}
              name="openings"
              type="number"
              min={1}
              max={100}
              defaultValue={1}
              required
            />
          </label>
        )}
      </div>
      {isEmergency ? (
        <>
          <label className="block space-y-1" htmlFor={`${formId}-contact`}>
            <span>
              <Trans>Contact member key</Trans>
            </span>
            <Input
              id={`${formId}-contact`}
              name="contact"
              autoComplete="off"
              spellCheck={false}
              maxLength={2400}
              required
            />
          </label>
          <label className="block space-y-1" htmlFor={`${formId}-safety`}>
            <span>
              <Trans>Safety number you verified with the contact</Trans>
            </span>
            <Input
              id={`${formId}-safety`}
              name="safety"
              inputMode="numeric"
              maxLength={35}
              required
            />
          </label>
        </>
      ) : (
        <label className="block space-y-1" htmlFor={`${formId}-passphrase`}>
          <span>
            <Trans>Separate passphrase (optional)</Trans>
          </span>
          <Input
            id={`${formId}-passphrase`}
            name="passphrase"
            type="password"
            autoComplete="new-password"
            maxLength={1024}
          />
        </label>
      )}
    </>
  );
}
