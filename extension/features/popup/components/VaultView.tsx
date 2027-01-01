import { Trans, useLingui } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { Input } from "@ui/components/ui/input";
import { type KeyboardEventHandler, useDeferredValue, useId, useState } from "react";
import { useItems, useOpenApp } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";
import { useItemActions } from "../hooks/useItemActions";
import { useResultNavigation } from "../hooks/useResultNavigation";
import { useSyncAction } from "../hooks/useSyncAction";
import { GenerateButton } from "./GenerateButton";
import { LockedView } from "./LockedView";
import { optionId, ResultList } from "./ResultList";

/** Search and matching metadata; only an unlocked desktop can fill or copy. */
export function VaultView({ autoFocus, unlocked }: { autoFocus: boolean; unlocked: boolean }) {
  const listId = useId();
  const [query, setQuery] = useState("");
  const deferred = useDeferredValue(query.trim());
  const items = useItems(deferred, unlocked);
  const [notice, setNotice] = useState<string | null>(null);
  const { onFill, onCopy, onConsumeHotp, hotpPending, sites } = useItemActions(
    deferred,
    unlocked,
    setNotice,
    items.data,
  );
  const sync = useSyncAction(setNotice);
  const openApp = useOpenApp();
  const current = deferred === query.trim();
  const list = current && items.data?.unlocked === unlocked ? items.data.items : [];
  const noResults = current && items.isSuccess && list.length === 0;
  const nav = useResultNavigation(list, onFill, onCopy, (id) => {
    document.getElementById(optionId(listId, id))?.scrollIntoView({ block: "nearest" });
  });

  if (sites) {
    const title = sites.row.title;
    const top = sites.choices[0]?.top;
    return (
      <section className="flex flex-col gap-2">
        <p className="break-all">
          <Trans>
            Choose the form on {top} to add to “{title}” and fill.
          </Trans>
        </p>
        <Button autoFocus variant="outline" onClick={() => sites.cancel()}>
          <Trans>Cancel</Trans>
        </Button>
        {sites.choices.map(({ site, ticket }) => (
          <Button
            className="h-auto whitespace-normal break-all"
            key={ticket}
            onClick={() => sites.choose(ticket)}
          >
            <Trans>Add and fill {site}</Trans>
          </Button>
        ))}
      </section>
    );
  }
  return (
    <section className="flex flex-col gap-2">
      {!unlocked && <LockedView />}
      <VaultSearchInput
        autoFocus={autoFocus}
        query={query}
        onQueryChange={setQuery}
        onKeyDown={nav.onKeyDown}
        listId={listId}
        expanded={list.length > 0}
        activeId={nav.picked ? optionId(listId, nav.picked.id) : undefined}
      />
      <p className="min-h-5 text-muted-foreground" role="status">
        {notice}
      </p>
      {items.isError && (
        <p role="alert">{errorText(errorCode(items.error), deferred ? "search" : "suggest")}</p>
      )}
      {openApp.isError && <p role="alert">{errorText(errorCode(openApp.error), "open_app")}</p>}
      <div role="status" className={noResults ? "text-muted-foreground" : "sr-only"}>
        {noResults &&
          (deferred ? <Trans>Nothing found.</Trans> : <Trans>No logins for this page.</Trans>)}
      </div>
      <ResultList
        id={listId}
        items={list}
        picked={nav.picked}
        onPick={nav.setActiveId}
        onFill={onFill}
        onCopy={onCopy}
        onConsumeHotp={onConsumeHotp}
        hotpPending={hotpPending}
        unlocked={unlocked}
      />
      {unlocked && (
        <VaultActions sync={sync} onGenerated={setNotice} onOpenApp={() => openApp.mutate()} />
      )}
    </section>
  );
}

interface VaultSearchInputProps {
  autoFocus: boolean;
  query: string;
  onQueryChange: (query: string) => void;
  onKeyDown: KeyboardEventHandler<HTMLInputElement>;
  /** The results listbox this combobox controls. */
  listId: string;
  expanded: boolean;
  activeId: string | undefined;
}

function VaultSearchInput(props: VaultSearchInputProps) {
  const { autoFocus, query, onQueryChange, onKeyDown, listId, expanded, activeId } = props;
  const { t } = useLingui();
  return (
    <Input
      type="search"
      autoFocus={autoFocus}
      value={query}
      onChange={(e) => onQueryChange(e.target.value)}
      onKeyDown={onKeyDown}
      placeholder={t`Search vault`}
      aria-label={t`Search vault`}
      role="combobox"
      aria-expanded={expanded}
      aria-controls={expanded ? listId : undefined}
      aria-activedescendant={activeId}
      aria-autocomplete="list"
    />
  );
}

interface VaultActionsProps {
  sync: { run: () => void; pending: boolean };
  onGenerated: (text: string) => void;
  onOpenApp: () => void;
}

function VaultActions({ sync, onGenerated, onOpenApp }: VaultActionsProps) {
  return (
    <div className="flex flex-wrap gap-2 border-t pt-2">
      <GenerateButton onNotice={onGenerated} />
      <Button
        variant="outline"
        size="sm"
        aria-busy={sync.pending}
        disabled={sync.pending}
        onClick={sync.run}
      >
        {sync.pending ? <Trans>Syncing…</Trans> : <Trans>Sync now</Trans>}
      </Button>
      <Button variant="ghost" size="sm" onClick={onOpenApp}>
        <Trans>Open rs-pass</Trans>
      </Button>
    </div>
  );
}
