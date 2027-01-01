const byId = (id) => document.getElementById(id);

export function createVaultLimitPanel({
  available,
  beginRequest,
  isCurrent,
  finishRequest,
  refresh,
  accessDenied,
  setStatus,
}) {
  const dialog = byId("vault-limit-dialog");
  const form = byId("vault-limit-form");
  const input = byId("vault-limit-count");
  const useConfig = byId("vault-limit-config");
  let limits = null;

  function clear() {
    dialog.close();
    form.reset();
    input.value = "";
    input.setCustomValidity("");
    byId("vault-limit-current").textContent = "";
  }

  byId("edit-vault-limit").addEventListener("click", () => {
    if (!available() || limits === null) return;
    useConfig.checked = limits.max_vaults_source === "config";
    input.disabled = useConfig.checked;
    // Configuration accepts u64 values beyond the editable browser integer range.
    input.value = Number.isSafeInteger(limits.max_vaults) ? String(limits.max_vaults) : "";
    input.setCustomValidity("");
    const current = limits.max_vaults === 0 ? "unlimited" : String(limits.max_vaults);
    const source = useConfig.checked ? "server configuration" : "admin override";
    byId("vault-limit-current").textContent = `Current: ${current} (${source}).`;
    dialog.showModal();
  });
  byId("cancel-vault-limit").addEventListener("click", clear);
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
    if (!useConfig.checked && (!/^[0-9]+$/.test(input.value) || !Number.isSafeInteger(count))) {
      input.setCustomValidity("Enter a whole number from 0 to 9007199254740991.");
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
    setStatus("Saving vault limit…");
    try {
      const response = await fetch("api/vault-limit", {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ max_vaults: limit }),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      await refresh("Vault limit saved. ");
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const status = error?.status;
      if (status === 401 || status === 403) {
        accessDenied();
        setStatus("Access denied. Sign in again with your admin token.", true);
      } else if (status === 429) {
        setStatus("Too many requests. Wait a moment, then save the vault limit again.", true);
      } else if (status === 400) {
        setStatus("Invalid vault limit. Enter a whole number from 0 to 9007199254740991.", true);
      } else {
        setStatus("Vault limit change could not be confirmed. Refresh before retrying.", true);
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
