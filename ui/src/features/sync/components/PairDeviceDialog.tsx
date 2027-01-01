import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon, SmartphoneIcon } from "lucide-react";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { BackendError, type P2pOffer } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { useCountdown } from "../hooks/useCountdown";
import { type OfferIntent, usePairingOffer } from "../hooks/usePairingOffer";

type PairingState = ReturnType<typeof usePairingOffer>["state"];

/** Existing device: one vault's offer as QR code and text, then compare the code the new
 * device shows. */
export function PairDeviceDialog({
  vault,
  name,
  intent = "device",
}: {
  vault: string;
  name: string;
  intent?: OfferIntent;
}) {
  const { t } = useLingui();
  const pairing = usePairingOffer(vault, intent);
  const [open, setOpen] = useState(false);
  const { state } = pairing;
  const offer = "offer" in state ? state.offer : undefined;
  const seconds = useCountdown(offer?.expires_at);
  const error = state.stage === "failed" ? errorOf(state.error) : null;

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next);
        if (next) void pairing.start();
        else pairing.reset();
      }}
    >
      <DialogTrigger
        render={
          <Button
            variant="outline"
            size="sm"
            aria-label={
              intent === "account"
                ? t`Pair all my Direct vaults…`
                : intent === "member"
                  ? t`Pair an invited member with ${name}`
                  : t`Pairing offer for ${name}`
            }
          />
        }
      >
        <SmartphoneIcon />
        {intent === "member" ? (
          <Trans>Pair an invited member…</Trans>
        ) : intent === "account" ? (
          <Trans>Pair all my Direct vaults…</Trans>
        ) : (
          <Trans>Pairing offer…</Trans>
        )}
      </DialogTrigger>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-md">
        <DialogHeader>
          <DialogTitle>
            {intent === "member" ? (
              <Trans>Pair an invited member with {name}</Trans>
            ) : intent === "account" ? (
              <Trans>Pair your Direct vaults</Trans>
            ) : (
              <Trans>Pair {name} with your other device</Trans>
            )}
          </DialogTitle>
          <DialogDescription>
            {intent === "member" ? (
              <Trans>
                An owner must verify the member key and invite them first. The recipient unlocks
                their own account and pastes this one-use offer in Settings → Vaults → “Join a vault
                shared with you” → Direct. It transfers signed membership and encrypted vault
                access, without your Secret Key. It does not invite anyone.
              </Trans>
            ) : (
              <Trans>
                On the other device paste this offer: in “Join existing vault” → Direct when it is
                new, else in Settings → Sync → “Get vaults from another device…” → Direct. It
                contains a one-time secret: share it only with your own device.
              </Trans>
            )}
          </DialogDescription>
        </DialogHeader>
        {offer && state.stage === "waiting" && <PairingOffer offer={offer} seconds={seconds} />}
        <PairingProgress state={state} intent={intent} />
        <ErrorText error={error} />
      </DialogContent>
    </Dialog>
  );
}

function PairingOffer({ offer, seconds }: { offer: P2pOffer; seconds: number }) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  const left = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  return (
    <div className="flex flex-col items-center gap-3">
      <img
        src={offer.qr}
        alt={t`QR code of the pairing offer`}
        className="size-56 rounded bg-white p-2"
      />
      <div className="text-center">
        <p className="text-sm">
          <Trans>Or type this pairing code</Trans>
        </p>
        <code className="select-all text-xl tracking-wide">{offer.typed_code}</code>
      </div>
      <details className="w-full text-sm">
        <summary>
          <Trans>Peer contact for pairing without local discovery</Trans>
        </summary>
        <code className="block select-all break-all py-2 text-xs">{offer.peer_contact}</code>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => copyValue(offer.peer_contact)}
        >
          <CopyIcon />
          <Trans>Copy public peer contact</Trans>
        </Button>
      </details>
      <div className="flex w-full items-start gap-1">
        <code className="max-h-20 flex-1 overflow-y-auto rounded border bg-muted p-2 text-xs break-all">
          {offer.text}
        </code>
        <IconButton
          variant="ghost"
          size="icon"
          label={t`Copy offer`}
          onClick={() => copyValue(offer.text)}
        >
          <CopyIcon />
        </IconButton>
      </div>
      <p role="timer" aria-live="off" className="text-sm text-muted-foreground tabular-nums">
        {seconds > 0 ? <Trans>Valid for {left}</Trans> : <Trans>Expired</Trans>}
      </p>
    </div>
  );
}

function PairingProgress({ state, intent }: { state: PairingState; intent: OfferIntent }) {
  return (
    <>
      {state.stage === "code" && (
        <div className="flex flex-col items-center gap-3" role="status">
          <p className="font-mono text-3xl tracking-widest">{state.code}</p>
          <p className="text-center text-sm text-muted-foreground">
            <Trans>Confirm in the system dialog, only if the new device shows this code.</Trans>
          </p>
        </div>
      )}
      {state.stage === "paired" && (
        <p role="status" className="text-sm">
          {intent === "member" ? (
            <Trans>
              Paired. The recipient uses their own account. Sync continues separately on both
              devices; pairing does not prove that every change arrived.
            </Trans>
          ) : (
            <Trans>Paired. Sync continues on both devices while they are unlocked.</Trans>
          )}
        </p>
      )}
    </>
  );
}

const errorOf = (error: unknown) =>
  error instanceof BackendError
    ? error
    : typeof error === "string"
      ? new BackendError(error as BackendError["code"])
      : error;
