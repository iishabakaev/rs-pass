import { Trans } from "@lingui/react/macro";
import { Section } from "@/components/Section";
import type { SshAgentKey } from "@/lib/backend";

export function SshKeyList({ keys }: { keys: SshAgentKey[] }) {
  return (
    <Section title={<Trans>Keys served</Trans>} level={3} as={keys.length ? "ul" : "div"}>
      {keys.length === 0 ? (
        <p className="px-3 py-2 text-muted-foreground">
          <Trans>No Ed25519 or ECDSA SSH keys yet. RSA and DSA keys are never served.</Trans>
        </p>
      ) : (
        keys.map((key) => (
          <li key={key.fingerprint} className="px-3 py-2 text-sm">
            <span className="block font-medium">{key.title}</span>
            <span className="block truncate font-mono text-xs text-muted-foreground">
              {key.fingerprint}
            </span>
            {key.hosts.length > 0 && (
              <span className="block truncate text-xs text-muted-foreground">
                {key.hosts.join(", ")}
              </span>
            )}
          </li>
        ))
      )}
    </Section>
  );
}
