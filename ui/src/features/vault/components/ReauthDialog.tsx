import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { useReauthPrompt } from "../hooks/useReauthPrompt";

/** Master password re-entry after the secret-access limit; then reveal/copy work again. */
export function ReauthDialog() {
  const { t } = useLingui();
  const { open, password, setPassword, pending, error, dismiss, submit } = useReauthPrompt();

  return (
    <Dialog open={open} onOpenChange={(next) => !next && dismiss()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>
            <Trans>Confirm it's you</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Many secrets were opened in a short time. Enter your master password to continue.
            </Trans>
          </DialogDescription>
        </DialogHeader>
        <form className="flex flex-col gap-4" onSubmit={submit}>
          <PasswordInput
            autoComplete="current-password"
            aria-label={t`Master password`}
            autoFocus
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          <ErrorText error={error} />
          <Button type="submit" disabled={!password || pending}>
            <Trans>Continue</Trans>
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  );
}
