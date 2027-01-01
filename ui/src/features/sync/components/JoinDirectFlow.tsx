import { Trans, useLingui } from "@lingui/react/macro";
import { useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { PasswordInput } from "@/components/PasswordInput";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { JoinedVaults } from "@/features/sharing/components/JoinedVaults";
import { isMobilePlatform, usePlatform } from "@/lib/platform";
import {
  type JoinDirectFlowState,
  type JoinDirectMode,
  useJoinDirectFlow,
} from "../hooks/useJoinDirectFlow";
import { usePairingQrScan } from "../hooks/usePairingQrScan";

interface JoinDirectFlowProps {
  /** New device: after the master password. */
  onJoined?: () => void;
  /** Device: first run; account: own further vault; member: an invited shared vault. */
  mode?: JoinDirectMode;
}

/** Enter the offer, compare the code with the other device. A new device then enters the
 * master password (the Secret Key comes from the other device); an unlocked account needs
 * nothing more. */
export function JoinDirectFlow({ onJoined, mode = "device" }: JoinDirectFlowProps) {
  const [attempt, setAttempt] = useState(0);
  return (
    <DirectFlow
      key={attempt}
      mode={mode}
      onJoined={onJoined}
      onCancel={() => setAttempt((current) => current + 1)}
    />
  );
}

function DirectFlow({
  mode,
  onJoined,
  onCancel,
}: {
  mode: JoinDirectMode;
  onJoined?: () => void;
  onCancel: () => void;
}) {
  const flow = useJoinDirectFlow(mode, onCancel, onJoined);
  if (flow.step.step === "offer") return <OfferStep flow={flow} mode={mode} />;
  if (flow.step.step === "code") return <CodeStep flow={flow} code={flow.step.code} />;
  return <PasswordStep flow={flow} />;
}

function OfferStep({ flow, mode }: { flow: JoinDirectFlowState; mode: JoinDirectMode }) {
  const { t } = useLingui();
  const { offer, setOffer, start, joinVault } = flow;
  const mobile = isMobilePlatform(usePlatform());
  const scanner = usePairingQrScan(mode, setOffer);
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        if (scanner.pending) event.preventDefault();
        else void flow.submitOffer(event);
      }}
    >
      <Label htmlFor="join-offer">{t`Pairing offer`}</Label>
      <Textarea
        id="join-offer"
        rows={3}
        spellCheck={false}
        className="font-mono text-xs"
        placeholder={mode === "member" ? "rs-pass://invite/…" : t`Pairing code or rspair1 offer`}
        value={offer}
        disabled={scanner.pending}
        onChange={(e) => setOffer(e.target.value)}
      />
      <p className="text-xs text-muted-foreground">
        {mode === "member" ? (
          <Trans>
            Paste an owner's invitation link and enter the one-time code they give you separately.
            If you already have access, paste a pairing offer from an existing member.
          </Trans>
        ) : (
          <Trans>
            On the other device: Settings → Sync → “Add a device…” → “Pairing offer…”, then copy the
            offer.
          </Trans>
        )}
      </p>
      {flow.invitation && (
        <>
          <Label htmlFor="invitation-code">{t`One-time invitation code`}</Label>
          <PasswordInput
            id="invitation-code"
            name="invitation-code"
            inputMode="numeric"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="none"
            required
            maxLength={64}
          />
        </>
      )}
      {flow.typed && (
        <>
          <Label htmlFor="join-peer">{t`Public peer contact (optional)`}</Label>
          <Textarea
            id="join-peer"
            rows={2}
            spellCheck={false}
            autoCapitalize="none"
            placeholder="rspeer1-…"
            value={flow.peer}
            disabled={start.pending}
            onChange={(e) => flow.setPeer(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            <Trans>
              Enter the contact from the other device when local discovery is unavailable.
            </Trans>
          </p>
        </>
      )}
      {mobile && (
        <Button
          type="button"
          variant="outline"
          disabled={scanner.pending || start.pending}
          onClick={() => void scanner.scanOffer()}
        >
          <Trans>Scan pairing QR code</Trans>
        </Button>
      )}
      {scanner.problem === "invalid" && (
        <p className="text-sm text-destructive" role="alert">
          <Trans>This QR code does not contain an rs-pass pairing offer.</Trans>
        </p>
      )}
      {scanner.problem === "unavailable" && (
        <p className="text-sm text-destructive" role="alert">
          <Trans>Camera unavailable. Paste the offer from the other device.</Trans>
        </p>
      )}
      <ErrorText error={scanner.error} />
      <ErrorText error={start.error ?? joinVault.error} />
      <Button type="submit" disabled={!offer.trim() || start.pending || scanner.pending}>
        {start.pending ? <Trans>Connecting…</Trans> : <Trans>Connect</Trans>}
      </Button>
      {mode !== "device" && <JoinedVaults result={joinVault.data} />}
      {mode === "member" && (
        <p className="text-xs text-muted-foreground">
          <Trans>
            Joined means installed on this device. Sync continues in the background. If a vault
            remains after an error, open Settings → Sync → its Details and use “Sync now”.
          </Trans>
        </p>
      )}
    </form>
  );
}

function CodeStep({ flow, code }: { flow: JoinDirectFlowState; code: string }) {
  const { confirm, joinVault } = flow;
  return (
    <div className="flex flex-col items-center gap-3" role="status">
      <p className="text-sm">
        <Trans>Does the other device show this code?</Trans>
      </p>
      <p className="font-mono text-3xl tracking-widest">{code}</p>
      {(confirm.pending || joinVault.isPending) && (
        <p className="text-sm text-muted-foreground">
          <Trans>Waiting for the other device to confirm…</Trans>
        </p>
      )}
      <ErrorText error={confirm.error} />
      <div className="flex gap-2">
        <Button disabled={confirm.pending || joinVault.isPending} onClick={flow.confirmCode}>
          <Trans>Same code</Trans>
        </Button>
        <Button variant="outline" onClick={flow.cancel}>
          <Trans>Different code</Trans>
        </Button>
      </div>
    </div>
  );
}

function PasswordStep({ flow }: { flow: JoinDirectFlowState }) {
  const { t } = useLingui();
  const { password, setPassword, finish } = flow;
  return (
    <form className="flex flex-col gap-3" onSubmit={flow.submitPassword}>
      <Label htmlFor="join-direct-password">{t`Master password`}</Label>
      <PasswordInput
        id="join-direct-password"
        autoComplete="current-password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
      <ErrorText error={finish.error} />
      <Button type="submit" disabled={!password || finish.pending}>
        {finish.pending ? <Trans>Joining…</Trans> : <Trans>Join vault</Trans>}
      </Button>
    </form>
  );
}
