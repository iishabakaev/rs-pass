const status = document.querySelector("#status");
const form = document.querySelector("#open");
const passphrase = document.querySelector("#passphrase");
const openButton = document.querySelector("#open-button");
const fields = document.querySelector("#fields");
const item = document.querySelector("#item");
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

const [version, vault, id, mode, seed, ...extra] = location.hash.slice(1).split("/");
if (version === "rs-share1" && uuid.test(vault) && uuid.test(id) &&
    ["open", "passphrase"].includes(mode) && /^[A-Za-z0-9_-]{43}$/.test(seed) && !extra.length) {
  void enable();
}

async function enable() {
  let wasm;
  try {
    wasm = await import("./web_vault.js");
    await wasm.default();
  } catch {
    status.textContent = "This server has no browser viewer. Copy the address into Snapshot shares in rs-pass.";
    return;
  }
  const protectedLink = mode === "passphrase";
  document.querySelector("#password-label").hidden = !protectedLink;
  passphrase.required = protectedLink;
  status.textContent = "Opening this item uses one delivery. Open it when you are ready.";
  form.hidden = false;
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (openButton.disabled) return;
    openButton.disabled = true;
    const password = protectedLink ? passphrase.value : undefined;
    passphrase.value = "";
    let share;
    try {
      share = new wasm.BrowserShare(vault, id, seed, password);
      const endpoint = new URL(`../v1/vaults/${vault}/shares/${id}/open`, location.href);
      endpoint.hash = "";
      const reply = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/cbor" },
        body: share.proof(),
        redirect: "error",
        cache: "no-store",
        credentials: "omit",
      });
      if (!reply.ok) throw new Error("unavailable");
      const opened = JSON.parse(share.reveal(new Uint8Array(await reply.arrayBuffer())));
      for (const [key, value] of [...opened.details, ...opened.secrets]) {
        const label = document.createElement("dt");
        const text = document.createElement("dd");
        label.textContent = key;
        text.textContent = value;
        fields.append(label, text);
      }
      history.replaceState(null, "", location.pathname + location.search);
      form.hidden = true;
      item.hidden = false;
      status.textContent = "Item opened.";
    } catch {
      status.textContent = "The link could not be opened. Check the passphrase, expiry, and delivery limit.";
    } finally {
      share?.free();
      openButton.disabled = false;
    }
  });
}

function clearItem() {
  fields.replaceChildren();
  item.hidden = true;
}
document.querySelector("#hide").addEventListener("click", clearItem);
window.addEventListener("pagehide", clearItem);
