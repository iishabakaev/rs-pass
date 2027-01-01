import { Trans } from "@lingui/react/macro";
import { Button } from "@ui/components/ui/button";
import { useOpenApp } from "../api/bridge-queries";
import { errorCode, errorText } from "../error-text";

export function LockedView() {
  const openApp = useOpenApp();
  return (
    <section className="flex flex-col gap-2">
      <p>
        <Trans>rs-pass is locked.</Trans>
      </p>
      <Button onClick={() => openApp.mutate()}>
        <Trans>Open rs-pass to unlock</Trans>
      </Button>
      {openApp.isError && <p role="alert">{errorText(errorCode(openApp.error), "open_app")}</p>}
    </section>
  );
}
