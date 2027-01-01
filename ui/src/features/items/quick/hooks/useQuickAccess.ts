import { useLingui } from "@lingui/react/macro";
import { type KeyboardEvent, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { quickCopyFields, useQuickCopy } from "@/features/items/hooks/useQuickCopy";
import { rowShortcut } from "@/features/items/hooks/useRowShortcuts";
import { backend, type ItemSummary, TOTP_CODE_FIELD } from "@/lib/backend";
import { toastError } from "@/lib/backend-errors";
import { useQuickResults } from "./useQuickResults";
import { useQuickShown } from "./useQuickShown";

/**
 * Query, results and the picked one; arrows move, Enter fills, Ctrl/Cmd+C copies, → at the end
 * of the search opens the details (`opened`) in place of the list.
 */
export function useQuickAccess() {
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const [opened, setOpened] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const { results, pending, error } = useQuickResults(query);
  const copy = useQuickCopy();
  const fillAndHide = useFillAndHide();
  const picked = results[Math.min(active, results.length - 1)];

  useQuickShown(() => {
    setQuery("");
    setActive(0);
    setOpened(null);
    input.current?.focus();
  });
  // Back from the details (and shown again from them): the search takes the keys again.
  useEffect(() => {
    if (!opened) input.current?.focus();
  }, [opened]);

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.defaultPrevented || e.nativeEvent.isComposing || !picked) return;
    const plain = !(e.altKey || e.ctrlKey || e.metaKey || e.shiftKey);
    if (plain && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      e.preventDefault();
      const step = e.key === "ArrowDown" ? 1 : -1;
      const next = Math.max(0, Math.min(results.length - 1, results.indexOf(picked) + step));
      setActive(next);
      document.getElementById(`quick-${results[next]?.id}`)?.scrollIntoView?.({ block: "nearest" });
      return;
    }
    if (plain && e.key === "Enter" && !e.repeat) {
      e.preventDefault();
      fillAndHide(picked);
      return;
    }
    if (plain && e.key === "ArrowRight" && input.current?.selectionStart === query.length) {
      e.preventDefault();
      setOpened(picked.id);
      return;
    }
    const field = rowShortcut(e);
    if (
      field &&
      !window.getSelection()?.toString() &&
      input.current?.selectionStart === input.current?.selectionEnd
    ) {
      e.preventDefault();
      copy(picked, field);
    }
  };

  return {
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
  };
}

/** Copies the password (one-time code for a TOTP item), then hides the window. */
function useFillAndHide() {
  const { t } = useLingui();
  return (item: ItemSummary) => {
    const fields = quickCopyFields(item);
    const field = fields.includes("password")
      ? "password"
      : fields.includes("code")
        ? TOTP_CODE_FIELD
        : null;
    if (!field) {
      toast.info(t`Nothing to copy from this item.`);
      return;
    }
    backend.itemCopy(item.id, field).then(() => backend.quickHide(), toastError);
  };
}
