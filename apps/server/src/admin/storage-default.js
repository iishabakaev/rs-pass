const byId = (id) => document.getElementById(id);

export function createStorageDefaultPanel({
  available,
  formatBytes,
  beginRequest,
  isCurrent,
  finishRequest,
  refresh,
  accessDenied,
  setStatus,
}) {
  const dialog = byId("storage-default-dialog");
  const form = byId("storage-default-form");
  const input = byId("storage-default-bytes");
  const useConfig = byId("storage-default-config");
  let limits = null;

  function clear() {
    dialog.close();
    form.reset();
    input.value = "";
    input.setCustomValidity("");
    byId("storage-default-current").textContent = "";
  }

  byId("edit-storage-default").addEventListener("click", () => {
    if (!available() || limits === null) return;
    useConfig.checked = limits.vault_quota_bytes_source === "config";
    input.disabled = useConfig.checked;
    // Configuration accepts u64 values beyond the editable browser integer range.
    input.value = Number.isSafeInteger(limits.vault_quota_bytes)
      ? String(limits.vault_quota_bytes)
      : "";
    input.setCustomValidity("");
    const current = formatBytes(limits.vault_quota_bytes);
    const source = useConfig.checked ? "server configuration" : "admin override";
    byId("storage-default-current").textContent = `Current: ${current} (${source}).`;
    dialog.showModal();
  });
  byId("cancel-storage-default").addEventListener("click", clear);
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
    const bytes = Number(input.value);
    if (!useConfig.checked && (!/^[0-9]+$/.test(input.value) || !Number.isSafeInteger(bytes))) {
      input.setCustomValidity("Enter a whole number from 0 to 9007199254740991.");
      input.reportValidity();
      return;
    }
    const limit = useConfig.checked ? null : bytes;
    clear();
    void save(limit);
  });

  async function save(limit) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    setStatus("Saving storage default…");
    try {
      const response = await fetch("api/storage-default", {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify({ vault_quota_bytes: limit }),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      await refresh("Storage default saved. ");
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const status = error?.status;
      if (status === 401 || status === 403) {
        accessDenied();
        setStatus("Access denied. Sign in again with your admin token.", true);
      } else if (status === 429) {
        setStatus("Too many requests. Wait a moment, then save the storage default again.", true);
      } else if (status === 400) {
        setStatus(
          "Invalid storage default. Enter a whole number from 0 to 9007199254740991.",
          true,
        );
      } else {
        setStatus("Storage default change could not be confirmed. Refresh before retrying.", true);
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
