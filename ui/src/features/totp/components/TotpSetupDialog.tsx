import { Trans, useLingui } from "@lingui/react/macro";
import { useRef } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { VaultBadge } from "@/components/VaultBadge";
import { itemKey } from "@/lib/backend";
import { useTotpSetupDialog } from "../hooks/useTotpSetupDialog";

/** "Add verification code" for an `otpauth://` link the app was opened with (iOS "Set Up Codes
 * In"): add it to a login or save it as a new item. Shown once unlocked. */
export function TotpSetupDialog() {
  const { t } = useLingui();
  const d = useTotpSetupDialog();
  // Focus the list, not the search box: on a phone the keyboard would cover the logins.
  const list = useRef<HTMLUListElement>(null);
  if (!d.setup) return null;
  const { issuer, account, logins } = d.setup;
  const label = [issuer, account].filter(Boolean).join(" — ");
  return (
    <Dialog key={d.setup.request_id} open onOpenChange={(open) => !open && d.dismiss()}>
      <DialogContent initialFocus={list}>
        <DialogHeader>
          <DialogTitle>
            <Trans>Add verification code</Trans>
          </DialogTitle>
          <DialogDescription>{label}</DialogDescription>
        </DialogHeader>
        {d.replacing ? (
          <p className="text-sm">
            <Trans>
              “{d.replacing.title}” already has a one-time password. Replace it? The old one stays
              in the item's history.
            </Trans>{" "}
            <VaultBadge id={d.replacing.target.vault_id} />
          </p>
        ) : (
          <>
            <Input
              type="search"
              aria-label={t`Search logins`}
              placeholder={t`Search logins`}
              value={d.query}
              onChange={(e) => d.setQuery(e.target.value)}
            />
            <ul
              ref={list}
              tabIndex={-1}
              aria-label={t`Logins`}
              className="flex max-h-72 flex-col gap-1 overflow-y-auto outline-none"
            >
              {logins.map((login) => (
                <li key={itemKey(login.target.vault_id, login.target.id)}>
                  <Button
                    variant="ghost"
                    className="h-auto min-h-11 w-full flex-col items-start gap-0 text-left"
                    disabled={d.pending}
                    onClick={() => d.pick(login)}
                  >
                    <span>
                      <Trans>Add to {login.title}</Trans> <VaultBadge id={login.target.vault_id} />
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {login.username}
                      {login.has_code && (
                        <>
                          {login.username && " · "}
                          <Trans>has a one-time password</Trans>
                        </>
                      )}
                    </span>
                  </Button>
                </li>
              ))}
            </ul>
            {logins.length === 0 && (
              <p className="text-sm text-muted-foreground">
                <Trans>No matching login.</Trans>
              </p>
            )}
          </>
        )}
        <ErrorText error={d.error} />
        <DialogFooter>
          {d.replacing ? (
            <>
              <Button variant="outline" onClick={() => d.setReplacing(null)}>
                <Trans>Back</Trans>
              </Button>
              <Button variant="destructive" disabled={d.pending} onClick={d.replace}>
                <Trans>Replace</Trans>
              </Button>
            </>
          ) : (
            <>
              <Button variant="outline" disabled={d.pending} onClick={d.dismiss}>
                <Trans>Cancel</Trans>
              </Button>
              <Button disabled={d.pending} onClick={d.saveNew}>
                <Trans>Save as new item</Trans>
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
