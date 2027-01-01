import { createDeviceLimitPanel } from "./device-limit.js";
import { createDevicePanel } from "./devices.js";
import { createRegistrationPanel } from "./registration.js";
import { createStorageDefaultPanel } from "./storage-default.js";
import { createVaultLimitPanel } from "./vault-limit.js";
import { createVaultPanel } from "./vaults.js";

const byId = (id) => document.getElementById(id);
const authPanel = byId("auth-panel");
const authForm = byId("auth-form");
const tokenInput = byId("admin-token");
const dashboard = byId("dashboard");
const sessionActions = byId("session-actions");
const statusMessage = byId("status-message");
const refreshButton = byId("refresh");
const previousButton = byId("previous-page");
const nextButton = byId("next-page");
const numberFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 });
const sizeFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
const timeFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});
let token = "";
let authenticated = false;
let currentAfter = null;
let previousCursors = [];
let nextAfter = null;
let requestId = 0;
let pendingRequest = null;
const controls = {
  formatBytes,
  numberFormat,
  timeFormat,
  available: () => authenticated && !pendingRequest,
  beginRequest() {
    if (!authenticated || pendingRequest) return null;
    const id = ++requestId;
    const controller = new AbortController();
    pendingRequest = controller;
    setBusy(true);
    return { id, controller, token };
  },
  isCurrent: (id) => id === requestId,
  finishRequest(id) {
    if (id !== requestId) return;
    pendingRequest = null;
    setBusy(false);
  },
  refresh: (outcome) => loadPage(currentAfter, [...previousCursors], outcome),
  accessDenied() {
    clearSession();
    tokenInput.focus();
  },
  setStatus,
};
const devicePanel = createDevicePanel(controls);
const vaultPanel = createVaultPanel({ ...controls, manageDevices: devicePanel.open });
const registrationPanel = createRegistrationPanel(controls);
const vaultLimitPanel = createVaultLimitPanel(controls);
const deviceLimitPanel = createDeviceLimitPanel(controls);
const storageDefaultPanel = createStorageDefaultPanel(controls);

function setStatus(message, error = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("is-error", error);
}

function setBusy(busy) {
  authForm.setAttribute("aria-busy", String(busy));
  dashboard.setAttribute("aria-busy", String(busy));
  tokenInput.disabled = busy;
  byId("connect").disabled = busy;
  refreshButton.disabled = busy || !authenticated;
  previousButton.disabled = busy || !authenticated || previousCursors.length === 0;
  nextButton.disabled = busy || !authenticated || nextAfter === null;
  devicePanel.setBusy(busy || !authenticated);
  for (const button of document.querySelectorAll(".vault-action, .admin-action")) {
    button.disabled = busy || !authenticated;
  }
}

function clearSession() {
  requestId += 1;
  if (pendingRequest) pendingRequest.abort();
  pendingRequest = null;
  vaultPanel.clear();
  devicePanel.clear();
  registrationPanel.clear();
  vaultLimitPanel.clear();
  deviceLimitPanel.clear();
  storageDefaultPanel.clear();
  token = "";
  tokenInput.value = "";
  tokenInput.removeAttribute("aria-invalid");
  authenticated = false;
  currentAfter = null;
  previousCursors = [];
  nextAfter = null;
  dashboard.hidden = true;
  authPanel.hidden = false;
  sessionActions.hidden = true;
  byId("vault-rows").replaceChildren();
  byId("server-limits").replaceChildren();
  for (const id of [
    "total-vaults",
    "total-bytes",
    "total-devices",
    "total-sessions",
    "total-rate-limit-hits",
  ]) {
    byId(id).textContent = "—";
  }
  for (const id of ["server-version", "server-database", "page-label", "rate-limit-since"]) {
    byId(id).textContent = "";
  }
  setBusy(false);
}

function formatBytes(bytes) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
  let unit = 0;
  while (bytes >= 1024 && unit < units.length - 1) {
    bytes /= 1024;
    unit += 1;
  }
  return `${sizeFormat.format(bytes)} ${units[unit]}`;
}

function validCounts(value, fields) {
  return (
    value !== null &&
    typeof value === "object" &&
    fields.every(
      (field) =>
        typeof value[field] === "number" && Number.isFinite(value[field]) && value[field] >= 0,
    )
  );
}

function validateOverview(data) {
  const counts = ["stored_bytes", "devices", "active_sessions"];
  const limits = [
    "vault_quota_bytes",
    "max_devices_per_vault",
    "max_vaults",
    "rate_limit_per_second",
    "rate_limit_burst",
  ];
  return (
    data !== null &&
    typeof data === "object" &&
    typeof data.version === "string" &&
    ["sqlite", "postgres"].includes(data.database) &&
    validCounts(data.limits, limits) &&
    typeof data.limits.registration_required === "boolean" &&
    ["config", "override"].includes(data.limits.registration_source) &&
    ["config", "override"].includes(data.limits.vault_quota_bytes_source) &&
    ["config", "override"].includes(data.limits.max_vaults_source) &&
    ["config", "override"].includes(data.limits.max_devices_per_vault_source) &&
    Number.isInteger(data.limits.max_devices_per_vault) &&
    data.limits.max_devices_per_vault <= 4294967295 &&
    validCounts(data.totals, ["vaults", ...counts]) &&
    validCounts(data.rate_limit, ["rejected_requests", "since_ms"]) &&
    Number.isSafeInteger(data.rate_limit.since_ms) &&
    data.rate_limit.since_ms <= 8_640_000_000_000_000 &&
    Array.isArray(data.vaults) &&
    data.vaults.length <= 100 &&
    data.vaults.every(
      (vault) =>
        validCounts(vault, counts) &&
        typeof vault.id === "string" &&
        vault.id.length > 0 &&
        (vault.quota_bytes === null ||
          (Number.isSafeInteger(vault.quota_bytes) && vault.quota_bytes >= 0)) &&
        (vault.last_sync_ms === null ||
          (Number.isSafeInteger(vault.last_sync_ms) &&
            vault.last_sync_ms >= 0 &&
            vault.last_sync_ms <= 8_640_000_000_000_000)),
    ) &&
    (data.next_after === null ||
      (typeof data.next_after === "string" && data.next_after.length > 0))
  );
}

function renderLimits(limits) {
  const rateLimitEnabled = limits.rate_limit_per_second > 0;
  const entries = [
    [
      "Storage default per vault",
      `${formatBytes(limits.vault_quota_bytes)} (${limits.vault_quota_bytes_source === "config" ? "configuration" : "admin override"})`,
    ],
    [
      "Devices per vault",
      `${numberFormat.format(limits.max_devices_per_vault)} (${limits.max_devices_per_vault_source === "config" ? "configuration" : "admin override"})`,
    ],
    [
      "Maximum vaults",
      `${limits.max_vaults === 0 ? "Unlimited" : numberFormat.format(limits.max_vaults)} (${limits.max_vaults_source === "config" ? "configuration" : "admin override"})`,
    ],
    [
      "Request rate",
      rateLimitEnabled ? `${numberFormat.format(limits.rate_limit_per_second)} / second` : "Off",
    ],
    [
      "Rate limit burst",
      rateLimitEnabled ? numberFormat.format(Math.max(1, limits.rate_limit_burst)) : "N/A",
    ],
    [
      "Registration token",
      `${limits.registration_required ? "Required" : "Not required"} (${limits.registration_source === "config" ? "configuration" : "admin override"})`,
    ],
  ];
  const fragment = document.createDocumentFragment();
  for (const [label, value] of entries) {
    const entry = document.createElement("div");
    const term = document.createElement("dt");
    const description = document.createElement("dd");
    term.textContent = label;
    description.textContent = value;
    entry.append(term, description);
    fragment.append(entry);
  }
  byId("server-limits").replaceChildren(fragment);
}

function renderOverview(data, page) {
  byId("total-vaults").textContent = numberFormat.format(data.totals.vaults);
  byId("total-bytes").textContent = formatBytes(data.totals.stored_bytes);
  byId("total-devices").textContent = numberFormat.format(data.totals.devices);
  byId("total-sessions").textContent = numberFormat.format(data.totals.active_sessions);
  byId("total-rate-limit-hits").textContent = numberFormat.format(
    data.rate_limit.rejected_requests,
  );
  byId("rate-limit-since").textContent =
    `Since ${timeFormat.format(new Date(data.rate_limit.since_ms))}`;
  byId("server-version").textContent = `Version ${data.version}`;
  byId("server-database").textContent = data.database === "sqlite" ? "SQLite" : "PostgreSQL";
  byId("page-label").textContent = `Page ${numberFormat.format(page)}`;
  renderLimits(data.limits);
  registrationPanel.render(data.limits);
  vaultLimitPanel.render(data.limits);
  deviceLimitPanel.render(data.limits);
  storageDefaultPanel.render(data.limits);
  vaultPanel.render(data.vaults, data.limits.vault_quota_bytes);
}

function errorMessage(status) {
  if (status === 401 || status === 403)
    return "Access denied. Check your admin token and try again.";
  if (status === 429) return "Too many requests. Wait a moment, then try again.";
  if (status >= 500) return "The server could not load the overview. Try again shortly.";
  if (status) return "The server could not load the overview. Check the server configuration.";
  return "Unable to load the overview. Check your connection and try again.";
}

async function loadPage(after, history, outcome = "") {
  if (pendingRequest) pendingRequest.abort();
  const id = ++requestId;
  const controller = new AbortController();
  pendingRequest = controller;
  setBusy(true);
  setStatus(`${outcome}Loading server overview…`);
  try {
    const query = after === null ? "" : `?${new URLSearchParams({ after })}`;
    const response = await fetch(`api/overview${query}`, {
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    if (id !== requestId) return;
    if (!response.ok) throw { status: response.status };
    const data = await response.json();
    if (id !== requestId) return;
    if (!validateOverview(data)) throw { status: 200 };
    const signingIn = !authenticated;
    renderOverview(data, history.length + 1);
    currentAfter = after;
    previousCursors = history;
    nextAfter = data.next_after;
    authenticated = true;
    dashboard.hidden = false;
    authPanel.hidden = true;
    sessionActions.hidden = false;
    if (signingIn) byId("main").focus();
    setStatus(
      `${outcome}Updated at ${new Intl.DateTimeFormat(undefined, { timeStyle: "medium" }).format(new Date())}.`,
    );
  } catch (error) {
    if (id !== requestId || controller.signal.aborted) return;
    const status = error?.status;
    if (!authenticated || status === 401 || status === 403) {
      clearSession();
      tokenInput.focus();
    }
    if (status === 401 || status === 403) tokenInput.setAttribute("aria-invalid", "true");
    setStatus(
      `${outcome}${outcome ? "Overview refresh failed. " : ""}${errorMessage(status)}`,
      true,
    );
  } finally {
    if (id === requestId) {
      pendingRequest = null;
      setBusy(false);
    }
  }
}

authForm.addEventListener("submit", (event) => {
  event.preventDefault();
  const enteredToken = tokenInput.value.trim();
  clearSession();
  if (!enteredToken) {
    setStatus("Enter your admin token.", true);
    tokenInput.focus();
    return;
  }
  token = enteredToken;
  sessionActions.hidden = false;
  void loadPage(null, []);
});

byId("sign-out").addEventListener("click", () => {
  clearSession();
  setStatus("Signed out. Your admin token has been cleared.");
  tokenInput.focus();
});

refreshButton.addEventListener("click", () => {
  if (authenticated) void loadPage(currentAfter, [...previousCursors]);
});

previousButton.addEventListener("click", () => {
  if (!authenticated || previousCursors.length === 0) return;
  const history = [...previousCursors];
  void loadPage(history.pop(), history);
});

nextButton.addEventListener("click", () => {
  if (authenticated && nextAfter !== null)
    void loadPage(nextAfter, [...previousCursors, currentAfter]);
});

window.addEventListener("pagehide", clearSession);
