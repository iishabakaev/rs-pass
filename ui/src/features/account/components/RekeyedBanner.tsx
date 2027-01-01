import { Trans } from "@lingui/react/macro";
import { TriangleAlertIcon } from "lucide-react";
import { useRekeyedStore } from "../stores/rekeyed";
import { RejoinDialog } from "./RejoinDialog";

/** Shown after a sync reported that another device changed the account's Secret Key. */
export function RekeyedBanner() {
  const rekeyed = useRekeyedStore((s) => s.rekeyed);
  if (!rekeyed) return null;
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center gap-3 border-b border-destructive/30 bg-destructive/5 px-4 py-2 text-sm"
    >
      <TriangleAlertIcon aria-hidden className="size-4 shrink-0 text-destructive" />
      <p className="min-w-0 flex-1">
        <Trans>
          Your Secret Key was changed on another device. This device no longer syncs until it joins
          again with the new Secret Key from the new Emergency Kit.
        </Trans>
      </p>
      <RejoinDialog />
    </div>
  );
}
