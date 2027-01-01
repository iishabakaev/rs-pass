import { plural } from "@lingui/core/macro";
import { useLingui } from "@lingui/react/macro";
import { useNavigate } from "@tanstack/react-router";
import { toast } from "sonner";
import { BackendError, type SyncAllResult, type SyncVaultError } from "@/lib/backend";
import { errorMessage } from "@/lib/backend-errors";
import { useVaultList } from "@/lib/vaults";

/** Toast for a "Sync now" of every vault: failed vaults by name, conflicts link to Settings → Sync. */
export function useSyncAllReport() {
  const { t, i18n } = useLingui();
  const navigate = useNavigate();
  const vaults = useVaultList();
  const named = vaults.length > 1;
  /** "Work: Secret Key changed…"; the vault name only when the account has several. */
  const failure = ({ vault, error }: SyncVaultError) => {
    const reason = i18n._(errorMessage(new BackendError(error.code, error.diagnostic)));
    const name = vaults.find((v) => v.id === vault)?.name ?? vault;
    return named ? t`${name}: ${reason}` : reason;
  };

  return ({ attached: count, total, errors }: SyncAllResult) => {
    const conflicts = total.conflicts.length;
    const action = conflicts
      ? {
          label: t`Show`,
          onClick: () => void navigate({ to: "/settings", search: { section: "sync" } }),
        }
      : undefined;
    const collided = conflicts ? t`Edited on two devices at once: ${conflicts}` : undefined;
    const refused = total.errors.map(({ device, error }) =>
      [t`Device: ${device}`, error.diagnostic].filter(Boolean).join(" "),
    );
    const methods = (total.transport_errors ?? []).map(({ transport, error }) => {
      const reason = i18n._(errorMessage(new BackendError(error.code, error.diagnostic)));
      return [transport, reason, error.diagnostic].filter(Boolean).join(" ");
    });
    const [first, ...rest] = errors;
    if (first) {
      const description =
        [
          first.error.diagnostic,
          ...rest.map((f) => [failure(f), f.error.diagnostic].filter(Boolean).join(" ")),
          ...refused,
          ...methods,
          collided,
        ]
          .filter(Boolean)
          .join(" ") || undefined;
      toast.error(failure(first), { description, action });
    } else if (methods.length) {
      toast.warning(t`Some sync methods could not finish.`, {
        description: [...methods, ...refused].join(" "),
        action,
      });
    } else if (refused.length) {
      toast.warning(t`Some device logs could not sync.`, {
        description: [...refused, collided].filter(Boolean).join(" "),
        action,
      });
    } else {
      const { pulled, pushed } = total;
      const title =
        count > 1
          ? plural(count, {
              one: `Synced # vault. Received ${pulled}, sent ${pushed}.`,
              other: `Synced # vaults. Received ${pulled}, sent ${pushed}.`,
            })
          : t`Synced. Received ${pulled}, sent ${pushed}.`;
      toast.success(title, { description: collided, action });
    }
  };
}
