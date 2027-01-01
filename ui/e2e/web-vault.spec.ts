import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { expect, type Page, test } from "@playwright/test";

const root = fileURLToPath(new URL("../../", import.meta.url));
const password = "web-vault-synthetic-master-password-7471";
const viewerPassword = "web-vault-synthetic-viewer-password-3181";
const itemPassword = "web-vault-synthetic-item-password-9924";
const attachmentText = "web-vault-synthetic-attachment-6914";
const title = "Web vault test login";
const env = Object.fromEntries(
  Object.entries(process.env).filter(([key]) => !key.startsWith("RS_PASS")),
);
const target = process.env.CARGO_TARGET_DIR ?? join(root, "target");

test("opens the shared encrypted vault in the browser and refuses removed members", async ({
  page,
}) => {
  const directory = await mkdtemp(join(tmpdir(), "rs-pass-web-vault-"));
  const base = `http://127.0.0.1:${await freePort()}`;
  let server: ChildProcess | undefined;
  try {
    server = await start(directory, base, "relay");
    expect((await fetch(`${base}/vault/`)).status).toBe(404);
    expect((await fetch(`${base}/vault/api/unknown/join`)).status).toBe(404);
    const owner = createVault(directory, base, "owner", password, title);
    const viewer = createVault(directory, base, "viewer", viewerPassword);
    const attachment = join(directory, "sample.txt");
    await writeFile(attachment, attachmentText);
    owner.run(["attachment", title, "add", attachment]);
    owner.run(["sync", "now"]);
    const account = viewer.run(["account", "key"]);
    const member = account.stdout.trim();
    const safety = account.stderr.match(/safety number:\s*([\d -]+)/i)?.[1]?.trim();
    if (!safety) throw new Error("CLI did not print the member safety number");
    owner.run([
      "vault",
      "share",
      "--member",
      member,
      "--safety-number",
      safety,
      "--role",
      "viewer",
    ]);
    await stop(server);

    // Change mode over the relay database and test with the normal served browser app.
    server = await start(directory, base, "vault-database");
    const wasm = await fetch(`${base}/vault/web_vault_bg.wasm`);
    expect(wasm.headers.get("Content-Type")).toContain("application/wasm");
    expect(wasm.headers.get("Cache-Control")).toBe("no-store");
    const browserReads: Promise<string | null>[] = [];
    const forbidden = [
      password,
      viewerPassword,
      owner.key,
      viewer.key,
      itemPassword,
      title,
      attachmentText,
    ];
    const browserErrors: string[] = [];
    page.on("pageerror", (error) => browserErrors.push(error.message));
    page.on("console", (message) => {
      if (message.type() === "error") browserErrors.push(message.text());
    });
    const requests: Array<{ url: string; body: Buffer; type: string | undefined }> = [];
    const payloads: Promise<Buffer>[] = [];
    page.on("request", (request) => {
      const url = request.url();
      requests.push({
        url,
        body: request.postDataBuffer() ?? Buffer.alloc(0),
        type: request.headers()["content-type"],
      });
      if (url.endsWith("/heads")) browserReads.push(request.headerValue("authorization"));
    });
    page.on("response", (response) => {
      if (response.ok() && /\/(join|log\/[^/?]+)(\?|$)/.test(response.url()))
        payloads.push(response.body());
    });

    await page.goto(`${base}/vault/`);
    await page.route(
      "**/vault/web_vault_bg.wasm",
      (route) => route.fulfill({ contentType: "application/wasm", body: "synthetic-invalid-wasm" }),
      { times: 1 },
    );
    await unlock(page, owner, "");
    await expect(page.getByRole("status")).toContainText("WEB-LOAD-ASSETS");
    await unlock(page, owner, "");
    await expect(page.getByRole("button", { name: title })).toBeVisible();
    await page.getByRole("button", { name: title }).click();
    await expect(page.getByText(itemPassword)).toHaveCount(0);
    await page.getByRole("button", { name: "Show secret fields" }).click();
    await expect(page.getByText(itemPassword, { exact: true })).toBeVisible();
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      page.getByRole("button", { name: "Download sample.txt" }).click(),
    ]);
    expect(await readFile(await download.path(), "utf8")).toBe(attachmentText);
    await page.evaluate(() => {
      URL.createObjectURL = () => {
        throw new Error("synthetic-private-stack-sentinel");
      };
    });
    await page.getByRole("button", { name: "Download sample.txt" }).click();
    await expect(page.getByRole("status")).toContainText("WEB-SAVE-ATTACHMENT");
    await expect(page.getByText(itemPassword, { exact: true })).toHaveCount(0);
    await expect(page.getByLabel("Master password")).toHaveValue("");
    expect(
      await page.evaluate(async () => [
        localStorage.length,
        sessionStorage.length,
        (await indexedDB.databases()).length,
        (await caches.keys()).length,
      ]),
    ).toEqual([0, 0, 0, 0]);

    await unlock(page, viewer, "incorrect password", owner.id);
    await expect(page.getByRole("status")).toContainText("WEB-UNLOCK-CREDENTIALS");
    await unlock(page, viewer, "", owner.id);
    await expect(page.getByRole("button", { name: title })).toBeVisible();
    const viewerAuthorization = await browserReads.at(-1);
    expect(viewerAuthorization).toMatch(/^Bearer /);
    if (!viewerAuthorization) throw new Error("Missing browser bearer");
    const requestOptions = { headers: { Authorization: viewerAuthorization } };
    const heads = `${base}/vault/api/${owner.id}/heads`;
    expect((await fetch(heads)).status).toBe(401);
    expect((await fetch(heads, requestOptions)).status).toBe(200);
    expect((await fetch(`${base}/v1/vaults/${owner.id}/heads`, requestOptions)).status).toBe(401);
    expect((await fetch(`${base}/vault/api/${viewer.id}/heads`, requestOptions)).status).toBe(403);
    expect(JSON.parse(owner.run(["sync", "usage", "--json"]).stdout).device_count).toBe(1);

    const writes = requests.filter(({ body }) => body.length !== 0);
    expect(requests.every(({ url }) => new URL(url).origin === base)).toBe(true);
    expect(writes).toHaveLength(4);
    for (const { url, body, type } of writes) {
      expect(url).toMatch(/\/(challenge|session)$/);
      expect(type).toBe("application/cbor");
      expect(body.length).toBeLessThan(150);
    }
    const encrypted = await Promise.all(payloads);
    for (const value of forbidden) {
      expect(requests.every(({ url, body }) => !url.includes(value) && !body.includes(value))).toBe(
        true,
      );
      expect(encrypted.every((body) => !body.includes(value))).toBe(true);
    }

    owner.run(["vault", "remove-member", safety, "--yes"]);
    expect((await fetch(heads, requestOptions)).status).toBe(403);
    await page.getByRole("button", { name: "Lock vault" }).click();
    await unlock(page, viewer, "", owner.id);
    await expect(page.getByRole("status")).toContainText("WEB-UNLOCK-ACCESS");

    const logRoute = "**/vault/api/*/log/*";
    await page.route(logRoute, async (route) => {
      const response = await route.fetch();
      const body = await response.body();
      const index = Math.floor(body.length / 2);
      body[index] = (body[index] ?? 0) ^ 1;
      await route.fulfill({ response, body });
    });
    await unlock(page, owner, "");
    await expect(page.getByRole("status")).toContainText("WEB-DECRYPT-INTEGRITY");
    expect(browserErrors.join("\n")).not.toMatch(
      /synthetic-(invalid-wasm|private-stack-sentinel)|CompileError/,
    );
    await expect(page.getByRole("button", { name: title })).toHaveCount(0);
    await page.unroute(logRoute);

    await unlock(page, owner, "");
    await expect(page.getByRole("button", { name: title })).toBeVisible();
    await page.getByRole("button", { name: "Lock vault" }).click();

    // Reclamation keeps the proof only when removing old revisions saves space.
    for (let revision = 0; revision < 8; revision++) {
      owner.run(["edit", title, "--username", `${revision}-${"x".repeat(2048)}`]);
    }
    owner.run(["edit", title, "--username", "After compaction"]);
    owner.run(["sync", "compact"]);
    owner.run(["sync", "now"]);
    expect(owner.run(["sync", "prune"]).stdout).toContain("prefix reclaimed");
    await unlock(page, owner, "");
    await expect(page.getByRole("button", { name: title })).toBeVisible();

    await page.getByRole("button", { name: "Lock vault" }).click();
    await page.route(logRoute, (route) => route.fulfill({ status: 404 }), { times: 1 });
    await unlock(page, owner, "");
    await page.getByRole("button", { name: title }).click();
    await expect(page.getByText("After compaction", { exact: true })).toBeVisible();
  } finally {
    if (server) await stop(server);
    await rm(directory, { recursive: true, force: true });
  }
});

test("opens a one-use item link without sending the fragment or a passphrase", async ({ page }) => {
  const directory = await mkdtemp(join(tmpdir(), "rs-pass-share-browser-"));
  const base = `http://127.0.0.1:${await freePort()}`;
  let server: ChildProcess | undefined;
  try {
    server = await start(directory, base, "relay");
    expect((await fetch(`${base}/vault/`)).status).toBe(404);
    const owner = createVault(directory, base, "share-owner", password, title);
    const passphrase = "synthetic-separate-share-passphrase";
    const link = owner
      .run(["share", "create", title, "--passphrase"], `${passphrase}\n`)
      .stdout.trim();
    const seed = new URL(link).hash.split("/").at(-1);
    if (!seed) throw new Error("Missing synthetic link seed");
    const requests: Array<{ url: string; body: Buffer; post: boolean }> = [];
    page.on("request", (request) => {
      requests.push({
        url: request.url(),
        body: request.postDataBuffer() ?? Buffer.alloc(0),
        post: request.method() === "POST",
      });
    });

    await page.goto(link);
    const open = page.getByRole("button", { name: "Open item" });
    await expect(open).toBeVisible();
    expect(requests.filter(({ post }) => post)).toHaveLength(0);
    await page.getByLabel("Share passphrase").fill("incorrect");
    await open.click();
    await expect(page.getByRole("status")).toContainText("could not be opened");

    await page.getByLabel("Share passphrase").fill(passphrase);
    await open.click();
    await expect(page.getByText(itemPassword, { exact: true })).toBeVisible();
    expect(new URL(page.url()).hash).toBe("");
    await page.getByRole("button", { name: "Clear item" }).click();
    await expect(page.getByText(itemPassword, { exact: true })).toHaveCount(0);
    expect(owner.run(["share", "list"]).stdout).toContain("openings=0");

    const posts = requests.filter(({ post }) => post);
    expect(posts.map(({ body }) => body.length)).toEqual([66, 66]);
    for (const { url, body } of requests) {
      expect(new URL(url).origin).toBe(base);
      expect(new URL(url).hash).toBe("");
      for (const secret of [seed, passphrase, itemPassword]) {
        expect(url.includes(secret) || body.includes(secret)).toBe(false);
      }
    }
  } finally {
    if (server) await stop(server);
    await rm(directory, { recursive: true, force: true });
  }
});

type Account = ReturnType<typeof createVault>;

async function unlock(page: Page, account: Account, wrongPassword: string, id = account.id) {
  await page.getByLabel("Vault ID", { exact: true }).fill(id);
  await page
    .getByLabel("Account vault ID", { exact: false })
    .fill(id === account.id ? "" : account.id);
  await page.getByLabel("Master password").fill(wrongPassword || account.password);
  await page.getByLabel("Secret Key").fill(account.key);
  await page.getByRole("button", { name: "Unlock vault" }).click();
}

function createVault(
  directory: string,
  base: string,
  name: string,
  password: string,
  title?: string,
) {
  const path = join(directory, `${name}.rspass`);
  let key = "";
  function run(args: string[], extra = "") {
    const result = spawnSync(
      join(target, "debug/rs-pass"),
      ["--password-stdin", "--no-keystore", "--vault", path, ...args],
      { input: `${password}\n${key}\n${extra}`, encoding: "utf8", env, timeout: 45_000 },
    );
    if (result.error || result.status !== 0) {
      throw new Error(
        `rs-pass ${args.slice(0, 2).join(" ")} failed: ${result.error ?? result.stderr}`,
      );
    }
    return result;
  }
  key = run(["init"]).stdout.match(/RP1-[\w-]+/)?.[0] ?? "";
  if (!key) throw new Error("CLI did not print a new Secret Key");
  if (title) run(["add", "login", "--title", title], `${itemPassword}\n`);
  run(["sync", "attach", "--server", base]);
  const { vault: id } = JSON.parse(run(["sync", "status", "--json"]).stdout);
  return { id: String(id), key, password, run };
}

async function freePort(): Promise<number> {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const address = probe.address();
  if (!address || typeof address === "string") throw new Error("No loopback port");
  const closed = once(probe, "close");
  probe.close();
  await closed;
  return address.port;
}

async function start(directory: string, base: string, mode: string) {
  const database = process.env.RS_PASS_TEST_POSTGRES_URL;
  if (database && !["127.0.0.1", "localhost", "[::1]"].includes(new URL(database).hostname)) {
    throw new Error("Use a disposable PostgreSQL database on loopback");
  }
  const child = spawn(join(target, "debug/rs-pass-server"), [], {
    env: {
      ...env,
      RS_PASS_SERVER_LISTEN: new URL(base).host,
      RS_PASS_SERVER_DATABASE_URL: database ?? join(directory, "relay.sqlite3"),
      RS_PASS_SERVER_MODE: mode,
      RS_PASS_SERVER_WEB_VAULT_ASSETS: join(root, "target/web-vault"),
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let errors = "";
  child.stderr?.on("data", (chunk) => {
    errors += String(chunk);
  });
  for (let attempt = 0; attempt < 100 && child.exitCode === null; attempt++) {
    if ((await fetch(`${base}/v1/health`).catch(() => null))?.ok) return child;
    await delay(50);
  }
  await stop(child);
  throw new Error(`Server startup failed: ${errors}`);
}

async function stop(process: ChildProcess) {
  if (process.exitCode !== null || process.signalCode !== null) return;
  const exited = once(process, "exit");
  process.kill();
  await exited;
}
