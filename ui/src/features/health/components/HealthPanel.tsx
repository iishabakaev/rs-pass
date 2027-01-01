import type { MessageDescriptor } from "@lingui/core";
import { Plural, Trans, useLingui } from "@lingui/react/macro";
import type { ReactNode } from "react";
import { ErrorText } from "@/components/ErrorText";
import { Page } from "@/components/Page";
import type { HealthReport } from "@/lib/backend";
import { STRENGTH_LABELS } from "@/lib/strength";
import { useHealthReport } from "../api/health";
import { DismissedList } from "./DismissedList";
import { FindingList } from "./FindingList";
import { HealthSummary } from "./HealthSummary";

interface HealthPanelProps {
  /** Below the summary: duplicate items (items feature). */
  duplicates: ReactNode;
  breachCheck: ReactNode;
}

export function HealthPanel({ duplicates, breachCheck }: HealthPanelProps) {
  const { data: report, error } = useHealthReport();
  return (
    <Page>
      <h1 className="max-md:hidden text-xl font-semibold">
        <Trans>Password health</Trans>
      </h1>
      <ErrorText error={error} />
      {report && (
        <>
          <HealthSummary report={report} />
          {duplicates}
          <PasswordFindings report={report} />
          <FindingList
            title={<Trans>Missing 2FA</Trans>}
            description={<Trans>The site supports one-time codes; add one to the login.</Trans>}
            findings={report.missing_2fa.map((item) => ({ item }))}
            finding="missing_two_factor"
          />
          <FindingList
            title={<Trans>Passkey upgrades</Trans>}
            description={
              <Trans>
                Open the site’s account security settings to add a passkey to this login.
              </Trans>
            }
            findings={report.passkey_upgrades.map((item) => ({ item }))}
            finding="passkey_upgrade"
          />
          <FindingList
            title={<Trans>Not secure (http)</Trans>}
            description={
              <Trans>The website address starts with http://: the login travels unencrypted.</Trans>
            }
            findings={report.insecure_urls.map((item) => ({ item }))}
            finding="insecure_url"
          />
          <FindingList
            title={<Trans>Expired cards</Trans>}
            description={<Trans>Update the card or move it to trash.</Trans>}
            findings={report.expired_cards.map((item) => ({ item }))}
            finding="card_expired"
          />
          <FindingList
            title={<Trans>Cards expiring soon</Trans>}
            description={<Trans>Expire within 60 days.</Trans>}
            findings={report.expiring_cards.map((item) => ({ item }))}
            finding="card_expiring"
          />
          <DismissedList dismissed={report.dismissed} />
        </>
      )}
      {breachCheck}
    </Page>
  );
}

/** Weak, reused and old passwords. */
function PasswordFindings({ report }: { report: HealthReport }) {
  const { i18n } = useLingui();
  return (
    <>
      <FindingList
        title={<Trans>Weak</Trans>}
        description={<Trans>Easy to guess. Generate a new one.</Trans>}
        finding="weak"
        findings={report.weak.map((w) => ({
          item: w.item,
          detail: i18n._(STRENGTH_LABELS[w.score] as MessageDescriptor),
        }))}
      />
      {report.reused.map((group, i) => (
        <FindingList
          // biome-ignore lint/suspicious/noArrayIndexKey: groups have no identity
          key={i}
          title={<Trans>Reused password</Trans>}
          description={<Trans>Same password on several logins. One leak exposes all.</Trans>}
          findings={group.map((item) => ({ item }))}
          finding="reused"
        />
      ))}
      <FindingList
        title={<Trans>Old</Trans>}
        description={<Trans>Not changed for over a year.</Trans>}
        finding="old"
        findings={report.old.map((o) => {
          const days = o.age_days;
          return { item: o.item, detail: <Plural value={days} one="# day" other="# days" /> };
        })}
      />
    </>
  );
}
