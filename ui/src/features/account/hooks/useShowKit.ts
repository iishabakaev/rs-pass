import { useState } from "react";
import { BackendError, type EmergencyKit } from "@/lib/backend";
import { useEmergencyKit } from "../api/account";

export function useShowKit() {
  const reveal = useEmergencyKit();
  const [asking, setAsking] = useState(false);
  const [kit, setKit] = useState<EmergencyKit | null>(null);
  const noKey = reveal.error instanceof BackendError && reveal.error.code === "secret_key_required";
  const onAskingChange = (open: boolean) => {
    setAsking(open);
    if (!open) reveal.clearError();
  };
  const confirm = async (password: string) => {
    const result = await reveal.run(password);
    if (!result.ok) {
      // Said in the card: nothing the dialog can fix.
      const code = result.error instanceof BackendError ? result.error.code : null;
      if (code === "secret_key_required") setAsking(false);
      return;
    }
    setAsking(false);
    setKit(result.value);
  };
  return { reveal, asking, setAsking, onAskingChange, confirm, kit, setKit, noKey };
}
