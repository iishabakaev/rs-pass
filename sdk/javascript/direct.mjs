// SPDX-License-Identifier: MPL-2.0

const MiB = 1024 * 1024;
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;

export class DirectError extends Error {
  constructor(code = "verification") {
    super("direct relay read failed");
    this.name = "DirectError";
    this.code = code;
  }
}

export class DirectClient {
  #account;
  #bindings;
  #endpoint;
  #vaults;
  #closed = new AbortController();

  // Pass initialized wasm-bindgen bindings from the same source revision.
  constructor(token, bindings) {
    if (typeof token !== "string" || token.length > MiB || /\P{ASCII}/u.test(token))
      fail("configuration");
    try {
      this.#bindings = bindings;
      this.#account = new bindings.MachineAccount(token);
      this.#vaults = JSON.parse(this.#account.vault_ids());
      this.#endpoint = relay(this.#account.endpoint());
    } catch {
      this.close();
      fail("configuration");
    }
  }

  vaults() {
    if (!this.#account) fail("closed");
    return this.#vaults.slice();
  }

  close() {
    this.#closed.abort();
    this.#account?.free();
    this.#account = undefined;
  }

  async read(vault, item, field, options = {}) {
    if (!this.#account) fail("closed");
    if (
      typeof vault !== "string" ||
      !uuid.test(vault) ||
      !this.#vaults.includes(vault.toLowerCase()) ||
      ![item, field].every(
        (value) => typeof value === "string" && value.length > 0 && value.isWellFormed(),
      ) ||
      item.length + field.length > 4096 ||
      new TextEncoder().encode(item + field).length > 4096
    )
      fail("reference");
    vault = vault.toLowerCase();
    let snapshot;
    try {
      const signals = [this.#closed.signal, AbortSignal.timeout(120_000)];
      if (options.signal) signals.push(options.signal);
      const signal = AbortSignal.any(signals);
      const root = new URL(`v1/vaults/${vault}/`, this.#endpoint);
      const get = (path, auth, optional = false) =>
        request(root, path, { signal, headers: auth }, 40 * MiB, optional);
      const post = (path, body) =>
        request(
          root,
          path,
          {
            method: "POST",
            body,
            signal,
            headers: { "Content-Type": "application/cbor" },
          },
          64 * 1024,
        );
      const join = await get("join");
      snapshot = this.#account.open(vault, join);
      const challenge = await post("challenge", this.#account.challenge());
      const proof = this.#account.proof(vault, challenge);
      let session;
      try {
        session = await post("session", proof);
      } finally {
        proof.fill(0);
      }
      const auth = authorization(this.#bindings, session);
      await download(snapshot, get, auth);
      const current = await get("join");
      if (current.length !== join.length || current.some((byte, index) => byte !== join[index]))
        fail();
      signal.throwIfAborted();
      const value = snapshot.machine_scalar(item, field);
      if (typeof value !== "string") fail("reference");
      return value;
    } catch (error) {
      if (error instanceof DirectError) throw error;
      fail(this.#closed.signal.aborted ? "closed" : "verification");
    } finally {
      snapshot?.free();
    }
  }
}

function relay(endpoint) {
  const url = new URL(endpoint);
  const loopback =
    url.hostname === "localhost" ||
    url.hostname === "[::1]" ||
    /^127(?:\.\d{1,3}){3}$/.test(url.hostname);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && loopback)) fail();
  if (url.username || url.password || url.search || url.hash) fail();
  if (!url.pathname.endsWith("/")) url.pathname += "/";
  return url;
}

function authorization(bindings, session) {
  try {
    return { Authorization: `Bearer ${bindings.session_token(session)}` };
  } finally {
    session.fill(0);
  }
}

async function download(snapshot, get, auth) {
  const devices = JSON.parse(snapshot.heads(await get("heads", auth)));
  const read = (id, after, optional = false) =>
    get(`devices/${id}/log?after=${after}`, auth, optional);
  const locator = JSON.parse(snapshot.checkpoint_locator());
  const checkpoint = locator && (await read(...locator, true));
  if (!checkpoint || !snapshot.checkpoint(checkpoint)) {
    const retained = await get("retained-checkpoint", auth, true);
    if (retained) snapshot.retained_checkpoint(retained);
  }
  for (const id of devices) {
    for (let after = snapshot.after(id); after !== undefined; after = snapshot.after(id)) {
      snapshot.apply_chunk(id, await read(id, after));
    }
  }
}

async function request(root, path, options, limit, optional = false) {
  let response;
  try {
    const url = new URL(path, root);
    if (globalThis.process?.versions?.node) {
      const { relayRequest } = await import("./relay-node.mjs");
      response = await relayRequest(url, options);
    } else {
      response = await fetch(url, {
        ...options,
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
    }
  } catch {
    fail(options.signal.aborted ? "cancelled" : "transport");
  }
  if (optional && response.status === 404) {
    await response.body?.cancel();
    return undefined;
  }
  if (!response.ok || !response.body || Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel();
    fail(response.status === 401 || response.status === 403 ? "authorization" : "transport");
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > limit) fail();
    chunks.push(chunk);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.length;
    chunk.fill(0);
  }
  return bytes;
}

function fail(code) {
  throw new DirectError(code);
}
