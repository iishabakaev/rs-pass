import { Plural, Trans, useLingui } from "@lingui/react/macro";
import { PencilIcon, UsersIcon } from "lucide-react";
import { type ReactNode, useState } from "react";
import { ErrorText } from "@/components/ErrorText";
import { IconButton } from "@/components/IconButton";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { VaultSummary } from "@/lib/backend";
import { useRenameVault } from "../api/vaults";
import { DeleteVaultButton } from "./DeleteVaultButton";

/** Name, item count, inline rename, delete from this device (not the personal vault). */
export function VaultRow({ vault, sharing }: { vault: VaultSummary; sharing?: ReactNode }) {
  const { t } = useLingui();
  const rename = useRenameVault();
  const [draft, setDraft] = useState<string | null>(null);

  if (draft !== null) {
    return (
      <VaultRenameRow
        vault={vault}
        draft={draft}
        onDraft={setDraft}
        onSave={() =>
          rename.mutate({ id: vault.id, name: draft }, { onSuccess: () => setDraft(null) })
        }
        pending={rename.isPending}
        error={rename.error}
      />
    );
  }
  const items = vault.items;
  return (
    <li className="flex items-center gap-3 py-2">
      <div className="min-w-0 flex-1">
        <VaultTitle vault={vault} />
        <p className="text-xs text-muted-foreground">
          <Plural value={items} one="# item" other="# items" />
          {vault.shared && (
            <>
              {" · "}
              <SharedRole role={vault.role} />
            </>
          )}
        </p>
      </div>
      {sharing}
      <IconButton
        variant="ghost"
        size="icon-sm"
        label={t`Rename ${vault.name}`}
        onClick={() => setDraft(vault.name)}
      >
        <PencilIcon />
      </IconButton>
      {!vault.personal && <DeleteVaultButton id={vault.id} name={vault.name} />}
    </li>
  );
}

function VaultRenameRow({
  vault,
  draft,
  onDraft,
  onSave,
  pending,
  error,
}: {
  vault: VaultSummary;
  draft: string;
  onDraft: (draft: string | null) => void;
  onSave: () => void;
  pending: boolean;
  error: unknown;
}) {
  const { t } = useLingui();
  return (
    <li className="flex flex-col gap-1 py-2">
      <form
        className="flex gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          onSave();
        }}
      >
        <Input
          aria-label={t`Name of ${vault.name}`}
          autoComplete="off"
          maxLength={64}
          value={draft}
          onChange={(e) => onDraft(e.target.value)}
          onKeyDown={(e) => e.key === "Escape" && onDraft(null)}
          autoFocus
        />
        <Button type="submit" disabled={!draft.trim() || pending}>
          <Trans>Save</Trans>
        </Button>
        <Button type="button" variant="ghost" onClick={() => onDraft(null)}>
          <Trans>Cancel</Trans>
        </Button>
      </form>
      <ErrorText error={error} />
    </li>
  );
}

/** Shared vaults: this account's role among the people who use it. */
function SharedRole({ role }: { role: VaultSummary["role"] }) {
  if (role === "owner") return <Trans>you are an owner</Trans>;
  if (role === "editor") return <Trans>you are an editor</Trans>;
  return <Trans>you are a viewer</Trans>;
}

/** Name with the Personal, Shared and Read only badges. */
function VaultTitle({ vault }: { vault: VaultSummary }) {
  const { t } = useLingui();
  return (
    <p className="flex items-center gap-2 truncate text-sm font-medium">
      {vault.name}
      {/* Until renamed the name already says it. */}
      {vault.personal && vault.name !== t`Personal` && (
        <Badge variant="outline">
          <Trans>Personal</Trans>
        </Badge>
      )}
      {vault.shared && (
        <Badge variant="outline">
          <UsersIcon aria-hidden />
          <Trans>Shared</Trans>
        </Badge>
      )}
      {vault.archived && (
        <Badge variant="outline">
          <Trans>Read only</Trans>
        </Badge>
      )}
    </p>
  );
}
