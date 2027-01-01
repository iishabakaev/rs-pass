import { Trans, useLingui } from "@lingui/react/macro";
import { cn } from "cn";
import { BrandMark } from "@/components/BrandMark";
import { ErrorText } from "@/components/ErrorText";
import { Input } from "@/components/ui/input";
import { KindIcon } from "@/features/items/components/KindIcon";
import type { ItemSummary } from "@/lib/backend";
import { shortcutLabel } from "@/lib/shortcuts";
import { useQuickAccess } from "../hooks/useQuickAccess";
import { QuickItemDetail } from "./QuickItemDetail";

/**
 * Search, arrows to pick, Enter copies the password (one-time code for a TOTP item) and hides
 * the window so the user pastes where they were. Ctrl/Cmd+C copies as in the item list. A click
 * or → shows the item's details in place of the list.
 */
export function QuickAccess() {
  const { t } = useLingui();
  const {
    query,
    setQuery,
    setActive,
    input,
    results,
    pending,
    error,
    picked,
    opened,
    setOpened,
    onKeyDown,
  } = useQuickAccess();

  if (opened) return <QuickItemDetail id={opened} onBack={() => setOpened(null)} />;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center gap-3 border-b p-3" data-tauri-drag-region>
        <BrandMark decorative className="size-6 shrink-0" />
        <Input
          ref={input}
          autoFocus
          value={query}
          placeholder={t`Search rs-pass`}
          aria-label={t`Search rs-pass`}
          role="combobox"
          aria-expanded
          aria-autocomplete="list"
          aria-controls="quick-results"
          aria-activedescendant={picked ? `quick-${picked.id}` : undefined}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
          }}
          onKeyDown={onKeyDown}
        />
      </div>
      <ErrorText error={error} />
      {results.length === 0 && !error && (
        <p role="status" className="px-3 py-2 text-center text-sm text-muted-foreground">
          {pending ? <Trans>Loading…</Trans> : <Trans>No items found.</Trans>}
        </p>
      )}
      <div
        id="quick-results"
        role="listbox"
        aria-label={t`Search rs-pass`}
        aria-busy={pending}
        className="min-h-0 flex-1 overflow-y-auto p-1"
      >
        {results.map((item, i) => (
          <QuickResult
            key={item.id}
            item={item}
            picked={item.id === picked?.id}
            onHover={() => setActive(i)}
            onPick={() => setOpened(item.id)}
          />
        ))}
      </div>
      <QuickHints />
    </div>
  );
}

function QuickHints() {
  const copyKey = shortcutLabel("CmdOrCtrl+C");
  return (
    <p className="border-t px-3 py-2 text-xs text-muted-foreground">
      <Trans>
        Enter: copy password and close · →: details · {copyKey}: username · +Shift: password · +Alt:
        code · Esc: close
      </Trans>
    </p>
  );
}

interface QuickResultProps {
  item: ItemSummary;
  picked: boolean;
  onHover: () => void;
  onPick: () => void;
}

function QuickResult({ item, picked, onHover, onPick }: QuickResultProps) {
  return (
    <button
      id={`quick-${item.id}`}
      type="button"
      role="option"
      tabIndex={-1}
      aria-selected={picked}
      className={cn(
        "flex w-full cursor-default items-center gap-3 rounded-md px-3 py-2 text-left",
        picked && "bg-accent text-accent-foreground",
      )}
      onMouseMove={onHover}
      onClick={onPick}
    >
      <KindIcon kind={item.kind} />
      <span className="min-w-0 flex-1 truncate">
        {item.title}
        {item.subtitle && (
          <span className="ml-2 text-sm text-muted-foreground">{item.subtitle}</span>
        )}
      </span>
    </button>
  );
}
