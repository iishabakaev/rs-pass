import type { AgentLogEntry, AgentSettings, Backend } from "../backend";

type AgentCommands = Pick<Backend, "agentsSettings" | "agentsSet" | "agentsLog" | "agentsLogClear">;

const MINUTES = [5, 15, 30, 60];

/** Browser stand-in: no bridge; one sample use so the log renders. */
export function agentCommands(): AgentCommands {
  let settings: AgentSettings = {
    enabled: false,
    vaults: [],
    approval_minutes: 15,
    minute_choices: MINUTES,
    bridge_failed: false,
  };
  let log: AgentLogEntry[] = [
    {
      at: new Date().toISOString(),
      agent: "claude-code",
      tool: "run",
      item_title: "GitHub",
      vault_name: "Personal",
      allowed: true,
    },
  ];
  return {
    agentsSettings: async () => settings,
    agentsSet: async (enabled, vaults, approvalMinutes) => {
      settings = { ...settings, enabled, vaults, approval_minutes: approvalMinutes };
      return settings;
    },
    agentsLog: async () => log,
    agentsLogClear: async () => {
      log = [];
      return null;
    },
  };
}
