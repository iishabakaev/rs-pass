import { useLingui } from "@lingui/react/macro";
import { useEffect } from "react";
import { toast } from "sonner";
import { backend } from "@/lib/backend";

const TOAST_ID = "ssh-agent-unlock";

/** While an SSH signature waits for unlock: a toast over the unlock screen. */
export function useSshUnlockToast(): void {
  const { t } = useLingui();
  useEffect(() => {
    let stop: (() => void) | undefined;
    let active = true;
    void backend
      .onSshAgentUnlock(({ key_title: title, waiting }) => {
        if (!waiting) {
          toast.dismiss(TOAST_ID);
          return;
        }
        const message = title
          ? t`Unlock to sign with SSH key “${title}”.`
          : t`Unlock to finish an SSH signature.`;
        toast.info(message, { id: TOAST_ID, duration: 60_000 });
      })
      .then((unlisten) => {
        if (active) stop = unlisten;
        else unlisten();
      });
    return () => {
      active = false;
      stop?.();
    };
  }, [t]);
}
