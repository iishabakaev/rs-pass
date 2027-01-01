import { Trans, useLingui } from "@lingui/react/macro";
import { CopyIcon } from "lucide-react";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { SafetyNumber } from "@/components/SafetyNumber";
import { Section } from "@/components/Section";
import { SectionContent } from "@/components/SectionContent";
import { Button } from "@/components/ui/button";
import type { EmergencyKit } from "@/lib/backend";
import { useClipboard } from "@/lib/clipboard";
import { useAccountKey } from "../api/account";
import { RekeyDialog } from "./RekeyDialog";
import { ShowKitDialog } from "./ShowKitDialog";

interface AccountSettingsProps {
  /** Shows the Emergency Kit (again, or new after a rekey); `onDone` once saved. */
  renderKit: (kit: EmergencyKit, onDone: () => void) => ReactNode;
}

/** Settings → Account: member key to be invited with, and rekey. */
export function AccountSettings({ renderKit }: AccountSettingsProps) {
  const { t } = useLingui();
  const { copyValue } = useClipboard();
  const { data: key, error } = useAccountKey();
  return (
    <Section
      title={<Trans>Account</Trans>}
      description={
        <Trans>
          To be invited into someone's vault, send them your member key. Then compare the safety
          number in person or by phone: theirs must show the same digits.
        </Trans>
      }
    >
      <SectionContent>
        <ErrorText error={error} />
        {key && (
          <dl className="grid gap-1 text-sm">
            <dt className="text-xs text-muted-foreground">
              <Trans>Member key</Trans>
            </dt>
            <dd className="flex items-center gap-2">
              {/* The key is long and only ever copied: show its ends, not all of it. */}
              <span className="min-w-0 truncate font-mono text-xs" title={t`Member key`}>
                {key.key.slice(0, 16)}…{key.key.slice(-8)}
              </span>
              <Button variant="outline" size="sm" onClick={() => copyValue(key.key)}>
                <CopyIcon />
                <Trans>Copy member key</Trans>
              </Button>
            </dd>
            <dt className="mt-2 text-xs text-muted-foreground">
              <Trans>Safety number</Trans>
            </dt>
            <dd>
              <SafetyNumber value={key.safety_number} />
            </dd>
          </dl>
        )}
        <div className="flex flex-wrap gap-2">
          <ShowKitDialog renderKit={renderKit} />
          <RekeyDialog renderKit={renderKit} />
        </div>
      </SectionContent>
    </Section>
  );
}
