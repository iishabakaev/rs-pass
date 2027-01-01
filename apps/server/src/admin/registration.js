const byId = (id) => document.getElementById(id);

export function createRegistrationPanel({
  available,
  beginRequest,
  isCurrent,
  finishRequest,
  refresh,
  accessDenied,
  setStatus,
}) {
  const dialog = byId("registration-dialog");
  const form = byId("registration-form");
  const mode = byId("registration-mode");
  const input = byId("registration-token");
  let limits = null;

  function clear() {
    dialog.close();
    form.reset();
    input.value = "";
    input.setCustomValidity("");
    byId("registration-current").textContent = "";
  }

  function updateMode() {
    input.disabled = mode.value !== "token";
    input.required = !input.disabled;
    input.value = "";
    input.setCustomValidity("");
  }

  byId("edit-registration").addEventListener("click", () => {
    if (!available() || limits === null) return;
    mode.value =
      limits.registration_source === "config"
        ? "config"
        : limits.registration_required
          ? "token"
          : "open";
    updateMode();
    byId("registration-current").textContent =
      `Current: ${limits.registration_required ? "token required" : "open registration"} (${limits.registration_source === "config" ? "server configuration" : "admin override"}).`;
    dialog.showModal();
  });
  byId("cancel-registration").addEventListener("click", clear);
  dialog.addEventListener("close", () => {
    if (!dialog.open) clear();
  });
  mode.addEventListener("change", updateMode);
  input.addEventListener("input", () => input.setCustomValidity(""));
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    if (mode.value === "token" && !/^[A-Za-z0-9._~+/=-]{32,256}$/.test(input.value)) {
      input.setCustomValidity("Use 32–256 ASCII letters, digits or -._~+/= characters.");
      input.reportValidity();
      return;
    }
    const change =
      mode.value === "token" ? { mode: "token", token: input.value } : { mode: mode.value };
    clear();
    void save(change);
  });

  async function save(change) {
    const request = beginRequest();
    if (!request) return;
    const { id, controller, token } = request;
    setStatus("Saving registration policy…");
    try {
      const response = await fetch("api/registration", {
        method: "PUT",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(change),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
      });
      if (!isCurrent(id)) return;
      if (response.status !== 204) throw { status: response.status };
      await refresh("Registration policy saved. ");
    } catch (error) {
      if (!isCurrent(id) || controller.signal.aborted) return;
      const status = error?.status;
      if (status === 401 || status === 403) {
        accessDenied();
        setStatus("Access denied. Sign in again with your admin token.", true);
      } else if (status === 429) {
        setStatus(
          "Too many requests. Wait a moment, then save the registration policy again.",
          true,
        );
      } else if (status === 400) {
        setStatus(
          "Invalid registration policy. Use a valid token different from your admin token.",
          true,
        );
      } else {
        setStatus("Registration change could not be confirmed. Refresh before retrying.", true);
      }
    } finally {
      if ("token" in change) change.token = "";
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
