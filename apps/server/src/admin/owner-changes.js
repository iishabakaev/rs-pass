const byId = (id) => document.getElementById(id);
const approvalPrefix = "rs-pass-admin-v1\0";
const actions = {
  "grant-service": {
    label: "Grant service access",
    help: "Ask the owner to run create-service or add-service. Enter the device ID printed by the CLI and select the approved role.",
    role: true,
  },
  "set-service-role": {
    label: "Change service role",
    help: "Ask the owner to run set-service-role with these device and member IDs and the requested role.",
    role: true,
  },
  "remove-service": {
    label: "Remove service access",
    help: "Ask the owner to run remove-service with these device and member IDs. Removing access rotates vault keys. The service can retain data it already read.",
  },
  "revoke-device": {
    label: "Apply signed revocation",
    help: "Ask the owner to run revoke-device with this device ID. Revocation rotates vault keys and stops this device from signing in. The device keeps old keys and data.",
  },
};

export function createOwnerChanges(available, apply) {
  const dialog = byId("owner-change-dialog");
  const form = byId("owner-change-form");
  const file = byId("owner-change-file");
  const deviceInput = byId("owner-change-device");
  const roleInput = byId("owner-change-role");
  let selected = null;

  function clear() {
    dialog.close();
    selected = null;
    form.reset();
    byId("owner-change-vault").textContent = "";
    byId("owner-change-member").textContent = "";
  }

  dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });
  byId("owner-change-cancel").addEventListener("click", clear);
  file.addEventListener("change", () => {
    const tooLarge = file.files[0]?.size > (4 * 1024 + 64) * 1024;
    file.setCustomValidity(tooLarge ? "This approval file is too large." : "");
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!selected || !available() || !file.files[0]) return;
    const intent = selected;
    const change = {
      ...intent,
      device: deviceInput.value.toLowerCase(),
      role: actions[selected.action].role ? roleInput.value : null,
      file: file.files[0],
    };
    const prefix = await change.file
      .slice(0, approvalPrefix.length)
      .text()
      .catch(() => "");
    if (selected !== intent || file.files[0] !== change.file || !available()) return;
    if (prefix !== approvalPrefix) {
      file.setCustomValidity("Choose an rs-pass owner approval file.");
      file.reportValidity();
      return;
    }
    clear();
    void apply(change);
  });

  return {
    clear,
    open(vault, action, device) {
      if (!available()) return;
      clear();
      file.setCustomValidity("");
      selected = { vault, action };
      const info = actions[action];
      const member = device?.service?.member;
      byId("owner-change-heading").textContent = info.label;
      byId("owner-change-help").textContent = info.help;
      byId("owner-change-vault").textContent = vault;
      byId("owner-change-member-row").hidden = !member;
      byId("owner-change-member").textContent = member ?? "";
      byId("owner-change-role-row").hidden = !info.role;
      roleInput.value = device?.service?.role ?? "viewer";
      deviceInput.value = device?.id ?? "";
      deviceInput.readOnly = Boolean(device);
      dialog.showModal();
    },
  };
}
