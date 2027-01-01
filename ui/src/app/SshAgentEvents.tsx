import { useSshUnlockToast } from "@/features/ssh-agent/hooks/useSshUnlockToast";

export function SshAgentEvents() {
  useSshUnlockToast();
  return null;
}
