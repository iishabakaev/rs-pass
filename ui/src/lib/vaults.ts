import { useLingui } from "@lingui/react/macro";
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { backend, type VaultSummary } from "./backend";

/** Shared by features that pick or show a vault; changes live in `features/vaults`. */
export const vaultKeys = { list: ["vaults"] as const };

/** Name Rust gives the personal vault; shown translated until renamed. */
const DEFAULT_PERSONAL_NAME = "Personal";
/** Name Rust gives a joined vault without one: `Vault <first 8 of id>` (crates/vault). */
const DEFAULT_NAME = /^Vault ([0-9a-f]{8})$/;
/** Name Rust gives a vault replaced by `vault_recreate`. */
const ARCHIVED_NAME = /^(.*) \(archived\)$/;

export const useVaults = () =>
  useQuery({ queryKey: vaultKeys.list, queryFn: () => backend.vaultList() });

/** Vault list once loaded (empty while loading), default names translated. */
export function useVaultList(): VaultSummary[] {
  const { t } = useLingui();
  const { data } = useVaults();
  return useMemo(
    () =>
      (data ?? []).map((v) => {
        if (v.personal && v.name === DEFAULT_PERSONAL_NAME) return { ...v, name: t`Personal` };
        const archived = v.archived ? ARCHIVED_NAME.exec(v.name)?.[1] : undefined;
        if (archived) return { ...v, name: t`${archived} (archived)` };
        const id = DEFAULT_NAME.exec(v.name)?.[1];
        return id && v.id.startsWith(id) ? { ...v, name: t`Vault ${id}` } : v;
      }),
    [data, t],
  );
}

/** Several vaults: show vault pickers and badges. */
export const useHasVaults = () => useVaultList().length > 1;

const personalVault = (vaults: VaultSummary[]) => vaults.find((v) => v.personal);

/** Viewers, removed members and archived (recreated) vaults only read. */
export const writable = (v: VaultSummary) => v.role !== "viewer" && !v.archived;

/** Vaults whose write permission is known, for actions on lists spanning several vaults. */
export function useWritableVaultIds(): ReadonlySet<string> {
  const vaults = useVaultList();
  return useMemo(() => new Set(vaults.filter(writable).map((v) => v.id)), [vaults]);
}

/** Whether this account may change items of vault `id`; `true` while unknown. */
export function useCanWrite(id: string | undefined): boolean {
  const vault = useVaultList().find((v) => v.id === id);
  return !vault || writable(vault);
}

/**
 * A vault picker's state: `initial` (if offered) or the personal vault until the user picks
 * one. `writableOnly`: targets for new or imported items.
 */
export function useVaultChoice(initial?: string, { writableOnly = false } = {}) {
  const vaults = useVaultList().filter((v) => !writableOnly || writable(v));
  const [picked, setPicked] = useState<string>();
  const start = vaults.some((v) => v.id === initial)
    ? initial
    : (personalVault(vaults) ?? vaults[0])?.id;
  return {
    vaults,
    many: vaults.length > 1,
    vault: picked ?? start,
    setVault: setPicked,
  };
}
