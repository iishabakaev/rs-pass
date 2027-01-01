import { Trans, useLingui } from "@lingui/react/macro";
import { ErrorText } from "@/components/ErrorText";
import type { VaultSummary } from "@/lib/backend";
import { useVaultMembers } from "../api/sharing";
import { InviteForm } from "./InviteForm";
import { LeaveVaultButton } from "./LeaveVaultButton";
import { MemberRow } from "./MemberRow";
import { RecreateVault } from "./RecreateVault";
import { ServiceAccountsSection } from "./service/ServiceAccountsSection";

/** Dialog body: mounted only while open, so members load on demand. */
export function SharingPanel({ vault }: { vault: VaultSummary }) {
  const { t } = useLingui();
  const { data: members, error } = useVaultMembers(vault.id);
  const owner = vault.role === "owner";
  return (
    <div className="flex flex-col gap-4">
      <ErrorText error={error} />
      {(vault.can_recreate || vault.archived) && (
        <RecreateVault vault={vault.id} name={vault.name} canRecreate={vault.can_recreate} />
      )}
      {vault.archived && (
        <p className="text-muted-foreground">
          <Trans>Replaced by a recreated vault: read-only, no longer syncs.</Trans>
        </p>
      )}
      <ul aria-label={t`Members`} className="divide-y">
        {members?.map((m) => (
          <MemberRow key={m.user_id} vault={vault.id} member={m} manage={owner} />
        ))}
      </ul>
      {owner && !vault.archived ? (
        <InviteForm vault={vault.id} />
      ) : (
        !owner && (
          <p className="text-muted-foreground">
            <Trans>Only owners of this vault can invite members or change their roles.</Trans>
          </p>
        )
      )}
      {owner && !vault.archived && <ServiceAccountsSection vault={vault.id} name={vault.name} />}
      {vault.can_leave && <LeaveVaultButton vault={vault.id} name={vault.name} />}
    </div>
  );
}
