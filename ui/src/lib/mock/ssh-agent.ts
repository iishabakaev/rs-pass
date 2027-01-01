import { type Backend, BackendError, type SshAgentKey, type SshAgentStatus } from "../backend";
import type { MockState } from "./state";

type SshAgentCommands = Pick<
  Backend,
  "sshAgentStatus" | "sshAgentSetEnabled" | "sshAgentSetVerification" | "onSshAgentUnlock"
>;

const SOCKET = "/Users/me/Library/Application Support/rs-pass/ssh-agent/agent.sock";

const text = (value: unknown): string =>
  Array.isArray(value) ? (value[0] ?? "") : typeof value === "string" ? value : "";

/** Browser stand-in: no socket; keys from mock `ssh_key` items, last list kept while locked. */
export function sshAgentCommands(state: MockState): SshAgentCommands {
  let enabled = false;
  let required = false;
  let cached: SshAgentKey[] = [];
  const keys = (): SshAgentKey[] => {
    if (!state.unlocked) return enabled ? cached : [];
    const listed = [...state.items.values()]
      .filter((i) => i.kind === "ssh_key" && i.trashed_at === null)
      .map((i) => ({
        title: i.title,
        fingerprint: text(i.fields.fingerprint),
        hosts: Array.isArray(i.fields.hosts) ? i.fields.hosts : [],
      }));
    if (enabled) cached = listed;
    return listed;
  };
  const status = (): SshAgentStatus => ({
    enabled,
    verification_available: true,
    verification_required: required,
    socket: SOCKET,
    env_line: `export SSH_AUTH_SOCK='${SOCKET}'`,
    keys: keys(),
  });
  return {
    sshAgentStatus: async () => status(),
    sshAgentSetEnabled: async (on) => {
      enabled = on;
      if (!on) cached = [];
      return status();
    },
    sshAgentSetVerification: async (next, password) => {
      if (!state.unlocked) throw new BackendError("locked");
      if (password !== state.password) throw new BackendError("wrong_password");
      required = next;
      return status();
    },
    onSshAgentUnlock: async () => () => {},
  };
}
