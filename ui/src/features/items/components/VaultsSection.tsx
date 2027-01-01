import { useLingui } from "@lingui/react/macro";
import { LibraryIcon, UsersIcon, VaultIcon } from "lucide-react";
import type { ItemSummary } from "@/lib/backend";
import { useHasVaults, useVaultList } from "@/lib/vaults";
import { SidebarLink } from "./SidebarLink";
import { SidebarSection } from "./SidebarSection";

/** Vault switcher, shown once the account has several vaults (Settings → Vaults adds them).
 * Shared vaults show the people icon. */
interface VaultsSectionProps {
  active?: string;
  items: ItemSummary[];
  onNavigate?: () => void;
}

export function VaultsSection({ active, items, onNavigate }: VaultsSectionProps) {
  const { t } = useLingui();
  const vaults = useVaultList();
  const many = useHasVaults();
  if (!many) return null;
  return (
    <SidebarSection title={t`Vaults`}>
      <SidebarLink
        search={{}}
        active={!active}
        onNavigate={onNavigate}
        icon={LibraryIcon}
        count={items.length}
      >
        {t`All vaults`}
      </SidebarLink>
      {vaults.map((v) => (
        <SidebarLink
          key={v.id}
          search={{ vault: v.id }}
          active={active === v.id}
          onNavigate={onNavigate}
          icon={v.shared ? UsersIcon : VaultIcon}
          note={v.shared ? t`shared` : undefined}
          count={items.filter((i) => i.vault_id === v.id).length}
        >
          {v.name}
        </SidebarLink>
      ))}
    </SidebarSection>
  );
}
