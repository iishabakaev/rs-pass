const byId = (id) => document.getElementById(id);
const form = byId("unlock");
const password = byId("password");
const secret = byId("secret");
const status = byId("status");
const vault = byId("vault");
const lock = byId("lock");
const submit = byId("unlock-button");
const cancel = byId("cancel");
const filter = byId("filter");
const items = byId("items");
const fields = byId("fields");
const secrets = byId("secrets");
const attachments = byId("attachments");
const reveal = byId("reveal");
let worker;
let summaries = [];
let selected;
let idle;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

if (isSecureContext) {
  submit.disabled = false;
} else {
  status.textContent = "Open this page over HTTPS or on a loopback address.";
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!isSecureContext || worker) return;
  const id = byId("vault-id").value.trim();
  const accountId = byId("account-vault").value.trim();
  if (!uuid.test(id) || (accountId && !uuid.test(accountId))) {
    status.textContent = "Enter the full vault ID from your synced device.";
    byId("vault-id").focus();
    return;
  }
  try {
    const current = new Worker(new URL("./worker.js", location.href), { type: "module" });
    worker = current;
    worker.onmessage = ({ data }) => { if (worker === current) receive(data); };
    worker.onerror = (event) => {
      event.preventDefault();
      if (worker === current) close("WEB-LOAD-ASSETS · Could not load the browser vault.");
    };
    submit.disabled = true;
    cancel.hidden = false;
    status.textContent = "Verifying and decrypting the vault…";
    worker.postMessage({ action: "unlock", id, accountId, password: password.value, secret: secret.value });
  } catch {
    close("WEB-LOAD-ASSETS · Could not load the browser vault.");
  } finally {
    password.value = "";
    secret.value = "";
  }
});

function receive(data) {
  if (data.type === "failed") {
    close(data.message);
  } else if (data.type === "opened") {
    summaries = data.items;
    form.hidden = true;
    vault.hidden = false;
    lock.hidden = false;
    renderItems();
    resetIdle();
    filter.focus();
  } else if (data.id === selected) {
    if (data.type === "details") showDetails(data.item);
    if (data.type === "secrets" && reveal.getAttribute("aria-expanded") === "true") {
      renderFields(secrets, data.fields);
      secrets.hidden = false;
    }
    if (data.type === "attachment") {
      try {
        download(data);
      } catch {
        close("WEB-SAVE-ATTACHMENT · Could not start the attachment download.");
      }
    }
  }
}

function renderItems() {
  const query = filter.value.trim().toLocaleLowerCase();
  const matches = summaries.filter(({ title, kind, tags }) =>
    [title, kind, ...tags].some((part) => part.toLocaleLowerCase().includes(query)));
  const rows = document.createDocumentFragment();
  for (const { id, title, kind } of matches) {
    const row = document.createElement("li");
    const button = document.createElement("button");
    const name = document.createElement("span");
    const category = document.createElement("small");
    button.type = "button";
    button.setAttribute("aria-pressed", String(id === selected));
    name.textContent = title || "Untitled item";
    category.textContent = kind;
    button.append(name, category);
    button.onclick = () => select(id);
    row.append(button);
    rows.append(row);
  }
  items.replaceChildren(rows);
  byId("empty").textContent = matches.length ? "" : query ? "No matching items." : "This vault has no items.";
}

function select(id) {
  selected = id;
  renderItems();
  hideSecrets();
  reveal.hidden = true;
  fields.replaceChildren();
  attachments.replaceChildren();
  byId("item-title").textContent = "Loading item…";
  worker.postMessage({ action: "details", id });
}

function showDetails(item) {
  const heading = byId("item-title");
  heading.textContent = item.title || "Untitled item";
  heading.focus();
  renderFields(fields, item.fields);
  reveal.hidden = !item.has_secrets;
  attachments.replaceChildren(...item.attachments.map((name) => {
    const row = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = `Download ${name}`;
    button.onclick = () => worker.postMessage({ action: "attachment", id: selected, name });
    row.append(button);
    return row;
  }));
}

function download({ name, bytes }) {
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  bytes.fill(0);
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

function renderFields(target, entries) {
  target.replaceChildren(...entries.flatMap(([label, value]) => {
    const term = document.createElement("dt");
    const detail = document.createElement("dd");
    term.textContent = label;
    detail.textContent = value;
    return [term, detail];
  }));
}

function hideSecrets() {
  secrets.hidden = true;
  secrets.replaceChildren();
  reveal.setAttribute("aria-expanded", "false");
  reveal.textContent = "Show secret fields";
}

function close(message = "") {
  clearTimeout(idle);
  worker?.terminate();
  worker = undefined;
  summaries = [];
  selected = undefined;
  filter.value = "";
  items.replaceChildren();
  fields.replaceChildren();
  attachments.replaceChildren();
  byId("item-title").textContent = "Select an item";
  byId("empty").textContent = "";
  hideSecrets();
  reveal.hidden = true;
  vault.hidden = true;
  form.hidden = false;
  lock.hidden = true;
  cancel.hidden = true;
  submit.disabled = !isSecureContext;
  password.value = "";
  secret.value = "";
  status.textContent = message;
  password.focus();
}

function resetIdle() {
  if (vault.hidden) return;
  clearTimeout(idle);
  idle = setTimeout(() => close("Vault locked after inactivity."), 5 * 60 * 1000);
}

filter.addEventListener("input", renderItems);
lock.addEventListener("click", () => close());
cancel.addEventListener("click", () => close());
reveal.addEventListener("click", () => {
  if (reveal.getAttribute("aria-expanded") === "true") {
    hideSecrets();
  } else {
    reveal.setAttribute("aria-expanded", "true");
    reveal.textContent = "Hide secret fields";
    worker.postMessage({ action: "secrets", id: selected });
  }
});
window.addEventListener("pagehide", () => close());
for (const event of ["pointerdown", "keydown", "input"]) {
  document.addEventListener(event, resetIdle);
}
