const byId = (id) => document.getElementById(id);

export function createQuotaDialog({ available, save, formatBytes }) {
  const dialog = byId("quota-dialog");
  const form = byId("quota-form");
  const input = byId("quota-bytes");
  const useDefault = byId("quota-default");
  let selectedVault = null;

  function clear() {
    dialog.close();
    selectedVault = null;
    byId("quota-vault").textContent = "";
    byId("quota-current").textContent = "";
    form.reset();
    input.setCustomValidity("");
  }

  byId("cancel-quota").addEventListener("click", clear);
  dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });
  useDefault.addEventListener("change", () => {
    input.disabled = useDefault.checked;
    input.setCustomValidity("");
  });
  input.addEventListener("input", () => input.setCustomValidity(""));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const bytes = Number(input.value);
    if (!useDefault.checked && (!/^[0-9]+$/.test(input.value) || !Number.isSafeInteger(bytes))) {
      input.setCustomValidity("Enter a whole number from 0 to 9007199254740991.");
      input.reportValidity();
      return;
    }
    const vault = selectedVault;
    const quota = useDefault.checked ? null : bytes;
    clear();
    if (vault !== null) void save(vault, quota);
  });

  return {
    operation: { label: "Edit storage quota" },
    open(vault, defaultQuota) {
      if (!available()) return;
      selectedVault = vault.id;
      byId("quota-vault").textContent = vault.id;
      const source = vault.quota_bytes === null ? "server default" : "override";
      const effective = vault.quota_bytes ?? defaultQuota;
      byId("quota-current").textContent =
        `Stored: ${formatBytes(vault.stored_bytes)}. Current quota: ${effective} bytes (${source}). Server default: ${defaultQuota} bytes.`;
      useDefault.checked = vault.quota_bytes === null;
      input.value = String(effective);
      input.disabled = useDefault.checked;
      input.setCustomValidity("");
      dialog.showModal();
    },
    clear,
  };
}
