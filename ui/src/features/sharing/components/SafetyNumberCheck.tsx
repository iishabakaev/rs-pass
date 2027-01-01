import { Trans } from "@lingui/react/macro";
import { useId } from "react";
import { ErrorText } from "@/components/ErrorText";
import { MasterPasswordInput } from "@/components/MasterPasswordInput";
import { SafetyNumber } from "@/components/SafetyNumber";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import type { InviteFlow } from "../hooks/useInviteFlow";
import { RoleSelect } from "./RoleSelect";

/** Second invite step: the owner confirms the key belongs to the person before inviting. */
export function SafetyNumberCheck({ flow }: { flow: InviteFlow }) {
  const id = useId();
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(e) => {
        e.preventDefault();
        flow.invite();
      }}
    >
      <p>
        <Trans>
          Compare this safety number with the one the person sees in their Settings → Account. Do it
          in person or by call, not over the channel the key came through.
        </Trans>
      </p>
      {flow.checked && <SafetyNumber value={flow.checked.safety_number} className="mx-auto" />}
      <Label className="flex items-center gap-2">
        <Checkbox checked={flow.matches} onCheckedChange={flow.setMatches} />
        <Trans>The safety numbers match</Trans>
      </Label>
      <div className="flex items-center gap-2">
        <Label id={`${id}-role`}>
          <Trans>Role</Trans>
        </Label>
        <RoleSelect aria-labelledby={`${id}-role`} value={flow.role} onChange={flow.setRole} />
      </div>
      <MasterPasswordInput value={flow.password} onChange={flow.setPassword} />
      <ErrorText error={flow.share.error} />
      <div className="flex gap-2">
        <Button type="submit" disabled={!flow.matches || !flow.password || flow.share.isPending}>
          <Trans>Invite</Trans>
        </Button>
        <Button type="button" variant="ghost" onClick={flow.back}>
          <Trans>Back</Trans>
        </Button>
      </div>
    </form>
  );
}
