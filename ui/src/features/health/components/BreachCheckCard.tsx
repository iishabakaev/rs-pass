import { Plural, Trans } from "@lingui/react/macro";
import { ShieldAlertIcon, ShieldCheckIcon } from "lucide-react";
import { ErrorText } from "@/components/ErrorText";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { useBreachCheck } from "../api/health";
import { FindingList } from "./FindingList";

interface BreachCheckCardProps {
  /** Device opt-in, owned by settings; composed in the route. */
  enabled: boolean;
  onEnabledChange: (enabled: boolean) => void;
}

export function BreachCheckCard({ enabled, onEnabledChange }: BreachCheckCardProps) {
  const check = useBreachCheck();
  const found = check.data ?? [];
  return (
    <>
      <Section
        title={<Trans>Breached passwords</Trans>}
        description={
          <Trans>
            Online check against Have I Been Pwned. Only the first 5 characters of each password's
            SHA-1 hash are sent (k-anonymity); the service never sees a password or a full hash, and
            padded answers hide how many matched. Off by default.
          </Trans>
        }
      >
        <SectionContent>
          <Label className="flex items-center gap-2 font-normal">
            <Switch checked={enabled} onCheckedChange={onEnabledChange} />
            <Trans>Allow online breach check on this device</Trans>
          </Label>
          <Button
            className="self-start"
            variant="outline"
            disabled={!enabled || check.isPending}
            onClick={() => check.mutate()}
          >
            <ShieldAlertIcon />
            {check.isPending ? <Trans>Checking…</Trans> : <Trans>Check for breaches</Trans>}
          </Button>
          <ErrorText error={check.error} />
          {check.isSuccess && found.length === 0 && (
            <p role="status" className="flex items-center gap-2 text-sm">
              <ShieldCheckIcon aria-hidden className="size-4 text-success" />
              <Trans>No password found in known breaches.</Trans>
            </p>
          )}
        </SectionContent>
      </Section>
      <BreachFindings found={found} />
    </>
  );
}

type BreachFinding = NonNullable<ReturnType<typeof useBreachCheck>["data"]>[number];

function BreachFindings({ found }: { found: BreachFinding[] }) {
  return (
    <FindingList
      title={<Trans>Found in breaches</Trans>}
      description={<Trans>Change these passwords now.</Trans>}
      finding="breached"
      findings={found.map((b) => {
        const count = b.count;
        return {
          item: b.item,
          detail: <Plural value={count} one="seen # time" other="seen # times" />,
        };
      })}
    />
  );
}
