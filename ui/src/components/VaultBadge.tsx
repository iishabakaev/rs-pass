import { useLingui } from "@lingui/react/macro";
import { UsersIcon } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { useHasVaults, useVaultList } from "@/lib/vaults";

/** Name of vault `id`, only when the account has several vaults; a shared one with the people
 * icon. */
export function VaultBadge({ id }: { id: string }) {
  const { t } = useLingui();
  const vaults = useVaultList();
  const many = useHasVaults();
  const vault = vaults.find((v) => v.id === id);
  if (!many || !vault) return null;
  return (
    <Badge variant="secondary" className="max-w-32 truncate">
      {vault.shared && <UsersIcon aria-hidden />}
      {vault.name}
      {vault.shared && <span className="sr-only">, {t`shared`}</span>}
    </Badge>
  );
}
