import { useLingui } from "@lingui/react/macro";
import { type FormEvent, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { BackendError, backend } from "@/lib/backend";
import { errorMessage } from "@/lib/backend-errors";
import { useSecretAction } from "@/lib/secret-action";
import { useP2pJoinVault } from "../api/p2p";

export type JoinDirectMode = "device" | "account" | "member";
type Step = { step: "offer" } | { step: "code"; code: string } | { step: "password" };

/** Member offers use their own route and the already unlocked recipient account. */
export function useJoinDirectFlow(
  mode: JoinDirectMode,
  onCancel: () => void,
  onJoined?: () => void,
) {
  const { t, i18n } = useLingui();
  const joinVault = useP2pJoinVault(mode);
  const [step, setStep] = useState<Step>({ step: "offer" });
  const [offer, setOffer] = useState("");
  const [peer, setPeer] = useState("");
  const invitation = mode === "member" && /^rs-pass:\/\/invite\//i.test(offer.trim());
  const typed = /^[a-f0-9]{4}/i.test(offer.trim());
  const [password, setPassword] = useState("");
  const attempt = useRef(0);
  const active = useRef(false);
  const start = useSecretAction((text: string, code: string) => {
    if (invitation) return backend.p2pInvitationJoinStart(text, code);
    return mode === "member" ? backend.p2pMemberJoinStart(text) : backend.p2pJoinStart(text);
  });
  const confirm = useSecretAction(() => backend.p2pJoinConfirm());
  const finish = useSecretAction((pw: string) => backend.p2pJoinFinish(pw));
  useEffect(
    () => () => {
      attempt.current += 1;
      if (active.current) void backend.p2pJoinCancel().catch(() => undefined);
      active.current = false;
    },
    [],
  );
  const cancel = () => {
    attempt.current += 1;
    active.current = false;
    void backend.p2pJoinCancel().catch(() => undefined);
    onCancel();
  };
  const submitOffer = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const current = ++attempt.current;
    active.current = true;
    joinVault.reset();
    const data = new FormData(e.currentTarget);
    const code = data.get("invitation-code")?.toString() ?? "";
    const field = e.currentTarget.elements.namedItem("invitation-code");
    if (field instanceof HTMLInputElement) field.value = "";
    const started = await start.run(
      typed && peer.trim() ? `${offer.trim()}@${peer.trim()}` : offer,
      code,
    );
    if (current !== attempt.current) return;
    if (
      !started.ok &&
      started.error instanceof BackendError &&
      started.error.code === "peer_contact_required"
    ) {
      active.current = false;
      return;
    }
    if (!invitation || started.ok) setOffer("");
    setPeer("");
    if (started.ok) setStep({ step: "code", code: started.value });
  };
  const confirmCode = async () => {
    const current = attempt.current;
    if (!(await confirm.run()).ok || current !== attempt.current) return;
    if (mode === "device") return setStep({ step: "password" });
    joinVault.mutate(undefined, {
      onSettled: () => {
        if (current !== attempt.current) return;
        active.current = false;
        setStep({ step: "offer" });
      },
    });
  };
  const submitPassword = async (e: FormEvent) => {
    e.preventDefault();
    const current = attempt.current;
    const done = await finish.run(password);
    if (current !== attempt.current) return;
    setPassword("");
    if (done.ok) {
      active.current = false;
      if (done.value.failed.length) {
        toast.warning(t`Some Direct vaults still need pairing. Retry in Settings → Sync.`, {
          description: done.value.failed
            .map(
              ({ vault, error }) =>
                `${vault}: ${i18n._(errorMessage(new BackendError(error.code, error.diagnostic)))}`,
            )
            .join(" "),
        });
      }
      onJoined?.();
    }
  };

  return {
    step,
    offer,
    setOffer,
    typed,
    invitation,
    peer,
    setPeer,
    password,
    setPassword,
    start,
    confirm,
    finish,
    joinVault,
    cancel,
    submitOffer,
    confirmCode,
    submitPassword,
  };
}

export type JoinDirectFlowState = ReturnType<typeof useJoinDirectFlow>;
