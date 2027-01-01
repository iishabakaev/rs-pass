import { useState } from "react";
import type { MemberKeyView, MemberRole } from "@/lib/backend";
import { useMemberKeyCheck, useShareVault } from "../api/sharing";

/** Paste key → check → compare safety number → invite. The key is public; no secret here. */
export function useInviteFlow(vault: string) {
  const [text, setText] = useState("");
  const [checked, setChecked] = useState<MemberKeyView | null>(null);
  const [matches, setMatches] = useState(false);
  const [role, setRole] = useState<MemberRole>("editor");
  const [invited, setInvited] = useState(false);
  const [password, setPassword] = useState("");
  const check = useMemberKeyCheck();
  const share = useShareVault(vault);

  const reset = () => {
    setChecked(null);
    setMatches(false);
    setRole("editor");
    setPassword("");
    share.reset();
  };
  return {
    text,
    setText: (value: string) => {
      setText(value);
      setInvited(false);
    },
    checked,
    acceptCandidate: (member: MemberKeyView) => {
      reset();
      setInvited(false);
      setChecked(member);
    },
    matches,
    setMatches,
    role,
    setRole,
    password,
    setPassword,
    invited,
    check,
    share,
    back: reset,
    runCheck: () => check.mutate(text, { onSuccess: setChecked }),
    invite: () =>
      checked &&
      matches &&
      password &&
      share.mutate(
        // The normalized key, not the pasted text.
        { key: checked.key, role, password },
        {
          onSuccess: () => {
            reset();
            setText("");
            setInvited(true);
          },
        },
      ),
  };
}

export type InviteFlow = ReturnType<typeof useInviteFlow>;
