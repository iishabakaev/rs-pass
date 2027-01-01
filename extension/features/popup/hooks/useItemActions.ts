import { useLingui } from "@lingui/react/macro";
import { useQueryClient } from "@tanstack/react-query";
import { useRef } from "react";
import type { CopyField, CustomHotpSource, Result } from "@/lib/bridge/protocol";
import {
  itemsKey,
  statusKey,
  useConsumeHotp,
  useCopy,
  useFill,
  useOpenApp,
} from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";

function sameSource(a: CustomHotpSource, b: CustomHotpSource): boolean {
  if (!a || !b) return false;
  if ("id" in a && !("label" in a) && "id" in b && !("label" in b))
    return typeof a.id === "string" && a.id.length > 0 && a.id === b.id;
  if ("label" in a && !("id" in a) && "label" in b && !("id" in b))
    return typeof a.label === "string" && a.label.length > 0 && a.label === b.label;
  return false;
}

/** Fill closes the popup on success. Copy and failures update the popup's status. */
export function useItemActions(
  query: string,
  unlocked: boolean,
  setNotice: (message: string) => void,
  snapshot?: Result<"suggest">,
) {
  const { t } = useLingui();
  const fill = useFill();
  const copy = useCopy();
  const hotp = useConsumeHotp();
  const consuming = useRef(false);
  const openApp = useOpenApp();
  const qc = useQueryClient();
  const onOpenError = (err: unknown) => setNotice(errorText(errorCode(err), "open_app"));

  const canUseSecrets = () => {
    const status = qc.getQueryData<Result<"status">>(statusKey);
    return (
      unlocked &&
      snapshot?.unlocked === true &&
      status?.paired === true &&
      status.unlocked &&
      qc.getQueryData([...itemsKey, unlocked, query]) === snapshot
    );
  };
  const onFill = (id: string, addSite = false, ticket?: string) => {
    if (!canUseSecrets()) {
      openApp.mutate(undefined, { onError: onOpenError });
      return;
    }
    const row = snapshot?.items.find((s) => s.id === id);
    if (!row || fill.isPending) return;
    fill.mutate(
      { row, addSite, ticket },
      {
        onSuccess: ({ filled, choices }) => {
          if (filled) window.close();
          else if (!choices) setNotice(t`Nothing to fill on this page.`);
        },
        onError: (err) => {
          const code = errorCode(err);
          const message = errorText(code, "fill");
          setNotice(
            addSite && code === "url_mismatch"
              ? `${message} ${t`Set the URL and matching rule in rs-pass.`}`
              : message,
          );
        },
      },
    );
  };
  const onCopy = (id: string, field: CopyField) => {
    if (!canUseSecrets()) {
      openApp.mutate(undefined, { onError: onOpenError });
      return;
    }
    copy.mutate(
      { id, field },
      {
        onSuccess: () => setNotice(t`Copied. The clipboard clears itself.`),
        onError: (err) => setNotice(errorText(errorCode(err), "copy")),
      },
    );
  };

  const onConsumeHotp = async (id: string, source?: CustomHotpSource) => {
    if (consuming.current) return;
    if (!canUseSecrets()) {
      openApp.mutate(undefined, { onError: onOpenError });
      return;
    }
    const item = snapshot?.items.find((item) => item.id === id);
    const allowed =
      source === undefined
        ? item?.has_hotp === true
        : item?.custom_hotps?.some((field) => sameSource(source, field.source));
    if (!allowed) return;
    consuming.current = true;
    try {
      await hotp.mutateAsync({ id, ...(source !== undefined && { source }) });
      setNotice(t`Copied. The clipboard clears itself.`);
    } catch (err) {
      const message = errorText(
        errorCode(err),
        source === undefined ? "consume_hotp" : "consume_custom_hotp",
      );
      setNotice(t`${message} The counter may have advanced. Another click uses the next code.`);
    } finally {
      consuming.current = false;
    }
  };

  const row = fill.variables?.row;
  const sites =
    row && snapshot?.items.includes(row) && fill.data?.choices
      ? {
          row,
          choices: fill.data.choices,
          cancel: fill.reset,
          choose: (ticket: string) => onFill(row.id, true, ticket),
        }
      : null;
  return { onFill, onCopy, onConsumeHotp, hotpPending: hotp.isPending, sites };
}
