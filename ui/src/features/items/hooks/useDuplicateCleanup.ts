import { plural } from "@lingui/core/macro";
import { useLingui } from "@lingui/react/macro";
import { toast } from "sonner";
import type { DuplicateGroup } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useVaultList, writable } from "@/lib/vaults";
import { useResolveDuplicates } from "../api/duplicates";
import { useBatchItems } from "../api/items";

/** "Keep newest" per group and "Clean up all" over the groups of writable vaults; the toast
 * offers Undo (a restore from trash). */
export function useDuplicateCleanup(groups: DuplicateGroup[]) {
  const { t } = useLingui();
  const resolve = useResolveDuplicates();
  const batch = useBatchItems();
  const readOnly = new Set(
    useVaultList()
      .filter((v) => !writable(v))
      .map((v) => v.id),
  );
  const open = groups.filter((g) => !readOnly.has(g.vault_id));
  const toTrash = open.reduce((n, g) => n + g.items.length - 1, 0);
  const run = (chosen: DuplicateGroup[]) =>
    resolve.mutateAsync(chosen.map((g) => g.items.map((i) => i.id))).then(({ trashed }) => {
      const moved = trashed.length;
      toast(
        plural(moved, {
          one: "# duplicate moved to trash",
          other: "# duplicates moved to trash",
        }),
        {
          action: {
            label: t`Undo`,
            onClick: () => batch.mutateAsync({ ids: trashed, op: "restore" }).catch(toastError),
          },
          duration: 8000,
        },
      );
    }, toastError);
  return {
    readOnly,
    toTrash,
    pending: resolve.isPending,
    keepNewest: (group: DuplicateGroup) => run([group]),
    cleanUpAll: () => run(open),
  };
}
