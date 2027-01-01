import init, { WebVault, session_token } from "./web_vault.js";

let vault;

class WebVaultFailure extends Error {
  constructor(code, message) {
    super(`${code} · ${message}`);
  }
}

const failure = (code, message) => new WebVaultFailure(code, message);
const integrity = () => failure("WEB-DECRYPT-INTEGRITY", "The server vault could not be verified. Sync a trusted device and try again.");

self.onmessage = async ({ data }) => {
  try {
    switch (data.action) {
      case "unlock":
        await unlock(data);
        break;
      case "details":
        postMessage({ type: "details", id: data.id, item: JSON.parse(vault.details(data.id)) });
        break;
      case "secrets":
        postMessage({ type: "secrets", id: data.id, fields: JSON.parse(vault.secrets(data.id)) });
        break;
      case "attachment": {
        const bytes = vault.attachment(data.id, data.name);
        postMessage({ type: "attachment", id: data.id, name: data.name, bytes }, [bytes.buffer]);
        break;
      }
    }
  } catch (error) {
    try { vault?.free(); } catch { /* The page will terminate the worker. */ }
    vault = undefined;
    const safe = error instanceof WebVaultFailure
      ? error
      : data.action === "attachment"
        ? failure("WEB-SAVE-ATTACHMENT", "Could not open the selected attachment.")
        : integrity();
    postMessage({ type: "failed", message: safe.message });
  }
};

async function unlock(data) {
  const root = new URL(`./api/${data.id}/`, self.location.href);
  let join;
  try {
    await loadWasm();
    join = await request(new URL("join", root));
    const account = data.accountId && data.accountId !== data.id
      ? await request(new URL(`./api/${data.accountId}/join`, self.location.href))
      : join;
    try {
      vault = WebVault.unlock(data.id, data.password, data.secret, account, join);
    } catch (error) {
      if (error === "WEB-UNLOCK-CREDENTIALS") {
        throw failure(error, "Could not unlock. Check the vault ID, master password and Secret Key.");
      }
      if (error === "WEB-UNLOCK-ACCESS") {
        throw failure(error, "This account does not have access to the vault.");
      }
      throw integrity();
    }
  } finally {
    data.password = "";
    data.secret = "";
  }
  const challenge = await request(new URL("challenge", root), {
    method: "POST",
    headers: { "Content-Type": "application/cbor" },
    body: vault.challenge_request(),
  });
  const session = await request(new URL("session", root), {
    method: "POST",
    headers: { "Content-Type": "application/cbor" },
    body: vault.answer(challenge),
  });
  const auth = { headers: { Authorization: `Bearer ${session_token(session)}` } };
  session.fill(0);
  const heads = JSON.parse(vault.heads(await request(new URL("heads", root), auth)));
  const read = (device, after) => request(new URL(`log/${device}?after=${after}`, root), auth);
  const checkpoint = JSON.parse(vault.checkpoint_locator());
  const seeded = checkpoint && await read(...checkpoint).then(bytes => vault.checkpoint(bytes), () => false);
  if (!seeded) {
    const proof = await request(new URL("retained-checkpoint", root), auth, true);
    if (proof) vault.retained_checkpoint(proof);
  }
  for (const device of heads) {
    for (let after = vault.after(device); after !== undefined; after = vault.after(device)) {
      vault.apply_chunk(device, await read(device, after));
    }
  }
  const current = await request(new URL("join", root));
  if (current.length !== join.length || current.some((byte, index) => byte !== join[index])) {
    throw failure("WEB-LOAD-CHANGED", "The vault changed during unlock. Try again.");
  }
  postMessage({ type: "opened", items: JSON.parse(vault.items()) });
}

async function loadWasm() {
  try {
    const url = new URL("./web_vault_bg.wasm", self.location.href);
    const response = await fetch(url, { credentials: "omit", cache: "no-store", redirect: "error" });
    if (!response.ok || response.headers.get("Content-Type") !== "application/wasm") {
      throw failure("WEB-LOAD-ASSETS", "Could not load the browser vault.");
    }
    await init({ module_or_path: await response.arrayBuffer() });
  } catch {
    throw failure("WEB-LOAD-ASSETS", "Could not load the browser vault.");
  }
}

async function request(url, options, optional = false) {
  let response;
  try {
    response = await fetch(url, { ...options, credentials: "omit", cache: "no-store", redirect: "error" });
  } catch {
    throw failure("WEB-LOAD-NETWORK", "Could not reach the vault server. Check the connection and try again.");
  }
  switch (response.status) {
    case 404:
      if (optional) return undefined;
      throw failure("WEB-LOAD-NOTFOUND", "Vault data is unavailable. Check the vault ID and sync a trusted device.");
    case 401:
    case 403: throw failure("WEB-LOAD-ACCESS", "The server refused access. Check the vault account and try again.");
    case 429: throw failure("WEB-LOAD-RATELIMITED", "Too many requests. Wait a moment and try again.");
  }
  if (!response.ok || !response.headers.get("Content-Type")?.startsWith("application/cbor")) {
    throw failure("WEB-LOAD-DOWNLOAD", "The vault server could not finish the download. Try again.");
  }
  try {
    return new Uint8Array(await response.arrayBuffer());
  } catch {
    throw failure("WEB-LOAD-DOWNLOAD", "The vault server could not finish the download. Try again.");
  }
}
