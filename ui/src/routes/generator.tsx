import { Trans } from "@lingui/react/macro";
import { createFileRoute } from "@tanstack/react-router";
import { Page } from "@/components/Page";
import { GeneratorHistory } from "@/features/generator/components/GeneratorHistory";
import { GeneratorPanel } from "@/features/generator/components/GeneratorPanel";

export const Route = createFileRoute("/generator")({ component: GeneratorRoute });

function GeneratorRoute() {
  return (
    <Page>
      <h1 className="max-md:hidden text-xl font-semibold">
        <Trans>Generator</Trans>
      </h1>
      <GeneratorPanel />
      <GeneratorHistory />
    </Page>
  );
}
