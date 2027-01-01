import { createOwnerChanges } from "./owner-changes.js";

const byId = (id) => document.getElementById(id);
const validId = (id) =>
  typeof id === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);

function validDevice(device) {
  const service = device?.service;
  return (
    validId(device?.id) &&
    typeof device.blocked === "boolean" &&
    (device.revoked === undefined || typeof device.revoked === "boolean") &&
    (service === undefined ||
      (validId(service?.member) &&
        (service.label === null || typeof service.label === "string") &&
        ["owner", "editor", "viewer"].includes(service.role) &&
        typeof service.removed === "boolean"))
  );
}

function validPage(data) {
  return (
    data !== null &&
    typeof data === "object" &&
    Array.isArray(data.devices) &&
    data.devices.length <= 100 &&
    data.devices.every(validDevice) &&
    (data.next_after === null || validId(data.next_after))
  );
}

function deviceAction(label, vault, device, run) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "button secondary";
  button.textContent = label;
  button.setAttribute("aria-label", `${label} ${device.id} for vault ${vault}`);
  button.addEventListener("click", run);
  return button;
}

function renderDevices(devices, vault, page, confirmDevice, openOwnerChange) {
  const rows = document.createDocumentFragment();
  for (const device of devices) {
    const row = document.createElement("tr");
    const id = document.createElement("th");
    id.scope = "row";
    const code = document.createElement("code");
    code.textContent = device.id;
    id.append(code);
    const state = document.createElement("td");
    const states = [];
    if (device.service) {
      const { label, role, removed } = device.service;
      states.push(`Service account${label ? ` · ${label}` : ""} · ${removed ? "Removed" : role}`);
    }
    if (device.revoked) states.push("Signed revocation");
    states.push(device.blocked ? "Blocked on relay" : "Not blocked");
    state.textContent = states.join(" · ");
    const action = document.createElement("td");
    const buttons = document.createElement("div");
    buttons.className = "actions";
    buttons.append(
      deviceAction(device.blocked ? "Unblock device" : "Block device", vault, device, () =>
        confirmDevice(device),
      ),
    );
    if (!device.revoked) {
      buttons.append(
        deviceAction("Apply signed revocation", vault, device, () =>
          openOwnerChange(vault, "revoke-device", device),
        ),
      );
    }
    if (device.service && !device.service.removed) {
      buttons.append(
        deviceAction("Change service role", vault, device, () =>
          openOwnerChange(vault, "set-service-role", device),
        ),
        deviceAction("Remove service access", vault, device, () =>
          openOwnerChange(vault, "remove-service", device),
        ),
      );
    }
    action.append(buttons);
    row.append(id, state, action);
    rows.append(row);
  }
  if (devices.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 3;
    cell.className = "empty-state";
    cell.textContent = "No registered devices on this page.";
    row.append(cell);
    rows.append(row);
  }
  byId("device-rows").replaceChildren(rows);
  byId("devices-page").textContent = `Page ${page} · Up to 100 devices per page`;
}

export function createDevicePanel({
  available,
  beginRequest,
  isCurrent,
  finishRequest,
  accessDenied,
  setStatus,
}) {
  const panel = byId("device-panel");
  const dialog = byId("device-block-dialog");
  let vault = null;
  let after = null;
  let history = [];
  let next = null;
  let selected = null;
  let busy = false;
  let opener = null;
  const ownerChanges = createOwnerChanges(available, applyOwnerChange);

  function notice(message, error = false) {
    const status = byId("devices-status");
    status.textContent = message;
    status.classList.toggle("is-error", error);
  }

  function setBusy(value) {
    busy = value;
    panel.setAttribute("aria-busy", String(value));
    for (const button of panel.querySelectorAll("button")) button.disabled = value;
    byId("devices-previous").disabled = value || history.length === 0;
    byId("devices-next").disabled = value || next === null;
  }

  function clearConfirmation() {
    dialog.close();
    selected = null;
    for (const id of ["device-block-vault", "device-block-device"]) byId(id).textContent = "";
  }

  function clear() {
    clearConfirmation();
    ownerChanges.clear();
    vault = null;
    after = null;
    history = [];
    next = null;
    opener = null;
    panel.hidden = true;
    byId("devices-vault").textContent = "";
    byId("device-rows").replaceChildren();
    byId("devices-page").textContent = "";
    notice("");
  }

  function confirm(device) {
    if (!available() || vault === null) return;
    selected = { vault, id: device.id, blocked: !device.blocked };
    const label = device.blocked ? "Unblock device" : "Block device";
    byId("device-block-heading").textContent = `${label}?`;
    byId("confirm-device-block").textContent = label;
    byId("device-block-vault").textContent = vault;
    byId("device-block-device").textContent = device.id;
    byId("device-block-effect").textContent = device.blocked
      ? "Restore this device's relay access. Unexpired stored tokens may work again. Owner-signed revocations and membership rules still apply."
      : "Refuse this device's new sessions and authenticated requests on this relay, including existing tokens. Requests already authorized may finish.";
    dialog.showModal();
  }

  function failed(error, outcome, mutating) {
    const status = error?.status;
    if (status === 401 || status === 403) {
      accessDenied();
      setStatus(`${outcome}Access denied. Sign in again with your admin token.`, true);
    } else {
      const reason =
        status === 404
          ? "This vault or device no longer exists. Refresh the overview and device list."
          : status === 429
            ? "Too many requests. Wait a moment, then refresh and retry."
            : mutating
              ? "Device change could not be confirmed. Refresh before retrying."
              : "Device list could not be loaded. Check your connection and try again.";
      notice(`${outcome}${outcome ? "Device list refresh failed. " : ""}${reason}`, true);
    }
  }

  async function load(cursor, previous, outcome = "") {
    if (vault === null) return;
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    const currentVault = vault;
    notice(`${outcome}Loading registered devices…`);
    try {
      const query = cursor === null ? "" : `?${new URLSearchParams({ after: cursor })}`;
      const response = await fetch(
        `api/vaults/${encodeURIComponent(currentVault)}/devices${query}`,
        {
          headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
          cache: "no-store",
          credentials: "omit",
          redirect: "error",
          referrerPolicy: "no-referrer",
          signal: controller.signal,
        },
      );
      if (!isCurrent(id) || vault !== currentVault) return;
      if (!response.ok) throw { status: response.status };
      const data = await response.json();
      if (!isCurrent(id) || vault !== currentVault) return;
      if (!validPage(data)) throw { status: 200 };
      after = cursor;
      history = previous;
      next = data.next_after;
      renderDevices(data.devices, vault, history.length + 1, confirm, ownerChanges.open);
      setBusy(busy);
      notice(`${outcome}Device list updated.`);
    } catch (error) {
      if (isCurrent(id) && !controller.signal.aborted && vault === currentVault) {
        failed(error, outcome, false);
      }
    } finally {
      finishRequest(id);
    }
  }

  async function applyOwnerChange(change) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    notice("Verifying owner approval…");
    const query = change.role === null ? "" : `?${new URLSearchParams({ role: change.role })}`;
    const target = `api/vaults/${encodeURIComponent(change.vault)}/devices/${encodeURIComponent(change.device)}`;
    try {
      const response = await fetch(`${target}/owner-change/${change.action}${query}`, {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/cbor" },
        body: change.file,
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      finishRequest(id);
      byId("devices-heading").focus();
      await load(after, [...history], "Owner-approved change applied. ");
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const details = new Map([
        [400, "The approval file or its selected device, action or role is invalid."],
        [403, "The signature or vault change could not be authorized."],
        [404, "This vault or device no longer exists. Refresh the list."],
        [
          409,
          "This approval no longer matches the vault. Refresh and ask for a new approval if needed.",
        ],
        [413, "The approval exceeds the server's size limit."],
        [429, "Too many requests. Wait a moment before retrying."],
        [507, "The signed change exceeds this vault's storage quota."],
      ]);
      if (error?.status === 401) {
        failed(error, "", true);
      } else {
        notice(
          details.get(error?.status) ??
            "The change could not be confirmed. Refresh before retrying.",
          true,
        );
      }
    } finally {
      finishRequest(id);
    }
  }

  async function mutate(change) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    notice(change.blocked ? "Blocking device…" : "Unblocking device…");
    try {
      const response = await fetch(
        `api/vaults/${encodeURIComponent(change.vault)}/devices/${encodeURIComponent(change.id)}/block`,
        {
          method: "PUT",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ blocked: change.blocked }),
          cache: "no-store",
          credentials: "omit",
          redirect: "error",
          referrerPolicy: "no-referrer",
          signal: controller.signal,
        },
      );
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      const outcome = `Device ${change.id} ${change.blocked ? "blocked on relay" : "unblocked"}. `;
      finishRequest(id);
      await load(after, [...history], outcome);
    } catch (error) {
      if (isCurrent(id) && !controller.signal.aborted) failed(error, "", true);
    } finally {
      finishRequest(id);
    }
  }

  byId("close-devices").addEventListener("click", () => {
    const target = opener;
    clear();
    if (target?.isConnected) target.focus();
  });
  byId("cancel-device-block").addEventListener("click", clearConfirmation);
  dialog.addEventListener("close", () => {
    if (!dialog.open) clearConfirmation();
  });
  byId("confirm-device-block").addEventListener("click", () => {
    const change = selected;
    clearConfirmation();
    if (change !== null) void mutate(change);
  });
  byId("devices-refresh").addEventListener("click", () => void load(after, [...history]));
  byId("grant-service").addEventListener("click", () => ownerChanges.open(vault, "grant-service"));
  byId("devices-previous").addEventListener("click", () => {
    if (!available() || history.length === 0) return;
    const previous = [...history];
    void load(previous.pop(), previous);
  });
  byId("devices-next").addEventListener("click", () => {
    if (available() && next !== null) void load(next, [...history, after]);
  });

  return {
    open(selectedVault, trigger) {
      if (!available()) return;
      clear();
      opener = trigger;
      vault = selectedVault.id;
      byId("devices-vault").textContent = vault;
      panel.hidden = false;
      byId("devices-heading").focus();
      void load(null, []);
    },
    clear,
    setBusy,
  };
}
