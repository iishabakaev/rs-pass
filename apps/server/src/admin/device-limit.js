const byId = (id) => document.getElementById(id);

export function createDeviceLimitPanel({
  available,
  beginRequest,
  isCurrent,
  finishRequest,
  refresh,
  accessDenied,
  setStatus,
}) {
  const dialog = byId("device-limit-dialog");
  const form = byId("device-limit-form");
  const input = byId("device-limit-count");
  const useConfig = byId("device-limit-config");
  let limits = null;

  function clear() {
    dialog.close();
    form.reset();
    input.value = "";
    input.setCustomValidity("");
    byId("device-limit-current").textContent = "";
  }

  byId("edit-device-limit").addEventListener("click", () => {
    if (!available() || limits === null) return;
    useConfig.checked = limits.max_devices_per_vault_source === "config";
    input.disabled = useConfig.checked;
    input.value = String(limits.max_devices_per_vault);
    input.setCustomValidity("");
    const current = String(limits.max_devices_per_vault);
    const source = useConfig.checked ? "server configuration" : "admin override";
    byId("device-limit-current").textContent = `Current: ${current} (${source}).`;
    dialog.showModal();
  });
  byId("cancel-device-limit").addEventListener("click", clear);
  dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });
  useConfig.addEventListener("change", () => {
    input.disabled = useConfig.checked;
    input.setCustomValidity("");
  });
  input.addEventListener("input", () => input.setCustomValidity(""));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const count = Number(input.value);
    if (
      !useConfig.checked &&
      (!/^[0-9]+$/.test(input.value) || !Number.isInteger(count) || count > 4294967295)
    ) {
      input.setCustomValidity("Enter a whole number from 0 to 4294967295.");
      input.reportValidity();
      return;
    }
    const limit = useConfig.checked ? null : count;
    clear();
    void save(limit);
  });

  async function save(limit) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    setStatus("Saving device limit…");
    try {
      const response = await fetch("api/device-limit", {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ max_devices_per_vault: limit }),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      await refresh("Device limit saved. ");
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const status = error?.status;
      if (status === 401 || status === 403) {
        accessDenied();
        setStatus("Access denied. Sign in again with your admin token.", true);
      } else if (status === 429) {
        setStatus("Too many requests. Wait a moment, then save the device limit again.", true);
      } else if (status === 400) {
        setStatus("Invalid device limit. Enter a whole number from 0 to 4294967295.", true);
      } else {
        setStatus("Device limit change could not be confirmed. Refresh before retrying.", true);
      }
    } finally {
      finishRequest(id);
    }
  }

  return {
    render(value) {
      limits = value;
    },
    clear() {
      limits = null;
      clear();
    },
  };
}
