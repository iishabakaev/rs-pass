import { Trans } from "@lingui/react/macro";
import { createFileRoute } from "@tanstack/react-router";

export const Route = createFileRoute("/items/")({ component: NoSelection });

/** Wide windows only; the page heading comes from the items layout. */
function NoSelection() {
  return (
    <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
      <p>
        <Trans>Select an item</Trans>
      </p>
    </div>
  );
}
