import { createQuotaDialog } from "./quotas.js";

const byId = (id) => document.getElementById(id);

const operations = {
  revoke: {
    label: "Revoke sessions",
    suffix: "/sessions",
    pending: "Revoking sessions…",
    success: "Sessions revoked for",
    retry: "revoking sessions",
    unknown: "Session revocation could not be confirmed. Refresh and retry if needed.",
  },
  delete: {
    label: "Delete vault",
    suffix: "",
    pending: "Deleting server vault…",
    success: "Server vault deleted:",
    retry: "deleting the vault",
    unknown: "Vault deletion could not be confirmed. Refresh before retrying.",
  },
};

export function createVaultPanel({
  formatBytes,
  numberFormat,
  timeFormat,
  available,
  beginRequest,
  isCurrent,
  finishRequest,
  refresh,
  accessDenied,
  setStatus,
  manageDevices,
}) {
  const confirmations = Object.entries(operations).map(([name, operation]) => {
    const dialog = byId(`${name}-dialog`);
    let selectedVault = null;
    byId(`cancel-${name}`).addEventListener("click", () => dialog.close());
    dialog.addEventListener("close", () => {
      if (dialog.open) return;
      selectedVault = null;
      byId(`${name}-vault`).textContent = "";
    });
    byId(`confirm-${name}`).addEventListener("click", () => {
      const vault = selectedVault;
      dialog.close();
      if (vault !== null) void mutateVault(vault, operation);
    });
    return {
      operation,
      open(vault) {
        if (!available()) return;
        selectedVault = vault.id;
        byId(`${name}-vault`).textContent = vault.id;
        dialog.showModal();
      },
      clear() {
        dialog.close();
        selectedVault = null;
        byId(`${name}-vault`).textContent = "";
      },
    };
  });

  confirmations.unshift(
    createQuotaDialog({
      available,
      formatBytes,
      save: (vault, quota) =>
        mutateVault(vault, {
          suffix: "/quota",
          method: "PUT",
          body: JSON.stringify({ quota_bytes: quota }),
          pending: "Saving storage quota…",
          success: "Storage quota saved for",
          retry: "saving the quota",
          unknown: "Quota change could not be confirmed. Refresh before retrying.",
        }),
    }),
  );

  function render(vaults, defaultQuota) {
    const fragment = document.createDocumentFragment();
    for (const vault of vaults) {
      const row = document.createElement("tr");
      const id = document.createElement("th");
      id.scope = "row";
      const code = document.createElement("code");
      code.textContent = vault.id;
      id.append(code);
      row.append(id);
      for (const value of [
        formatBytes(vault.stored_bytes),
        `${formatBytes(vault.quota_bytes ?? defaultQuota)} (${vault.quota_bytes === null ? "default" : "override"})`,
        numberFormat.format(vault.devices),
        numberFormat.format(vault.active_sessions),
      ]) {
        const cell = document.createElement("td");
        cell.className = "numeric";
        cell.textContent = value;
        row.append(cell);
      }
      const activity = document.createElement("td");
      activity.className = "sync-activity";
      if (vault.last_sync_ms === null) {
        activity.textContent = "No activity recorded";
      } else {
        const date = new Date(vault.last_sync_ms);
        const time = document.createElement("time");
        time.dateTime = date.toISOString();
        time.textContent = timeFormat.format(date);
        time.title = time.dateTime;
        activity.append(time);
      }
      row.append(activity);
      const actions = document.createElement("td");
      const controls = document.createElement("div");
      controls.className = "vault-controls";
      const devices = document.createElement("button");
      devices.type = "button";
      devices.className = "button secondary vault-action";
      devices.textContent = "Manage devices";
      devices.setAttribute("aria-label", `Manage devices for vault ${vault.id}`);
      devices.addEventListener("click", () => manageDevices(vault, devices));
      controls.append(devices);
      for (const confirmation of confirmations) {
        const { label } = confirmation.operation;
        const button = document.createElement("button");
        button.type = "button";
        button.className = "button secondary vault-action";
        button.textContent = label;
        button.setAttribute("aria-label", `${label} for vault ${vault.id}`);
        button.addEventListener("click", () => confirmation.open(vault, defaultQuota));
        controls.append(button);
      }
      actions.append(controls);
      row.append(actions);
      fragment.append(row);
    }
    if (vaults.length === 0) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 7;
      cell.className = "empty-state";
      cell.textContent = "No vaults on this page.";
      row.append(cell);
      fragment.append(row);
    }
    byId("vault-rows").replaceChildren(fragment);
  }

  async function mutateVault(vault, operation) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    setStatus(operation.pending);
    try {
      const response = await fetch(`api/vaults/${encodeURIComponent(vault)}${operation.suffix}`, {
        method: operation.method ?? "DELETE",
        headers: {
          Authorization: `Bearer ${token}`,
          ...(operation.body ? { "Content-Type": "application/json" } : {}),
        },
        ...(operation.body ? { body: operation.body } : {}),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      await refresh(`${operation.success} ${vault}. `);
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const status = error?.status;
      if (status === 401 || status === 403) {
        accessDenied();
        setStatus("Access denied. Sign in again with your admin token.", true);
      } else if (status === 429) {
        setStatus(`Too many requests. Wait a moment, then try ${operation.retry} again.`, true);
      } else if (status === 400) {
        setStatus("Invalid quota. Refresh the overview and enter a whole number of bytes.", true);
      } else if (status === 404) {
        setStatus("This vault no longer exists. Refresh the overview.", true);
      } else {
        setStatus(operation.unknown, true);
      }
    } finally {
      finishRequest(id);
    }
  }

  function clear() {
    for (const confirmation of confirmations) confirmation.clear();
  }

  return { render, clear };
}
