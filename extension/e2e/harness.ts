import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

export const ROOT = resolve(import.meta.dirname, "../..");
const BIN = process.env.RS_PASS_E2E_BIN_DIR ?? join(ROOT, "target/debug");
export const NATIVE_HOST = join(BIN, "rs-pass-native-host");
export const EXTENSION_DIR = join(ROOT, "extension/.output/chrome-mv3");
export const EXTENSION_ID = "fcigchdmohjcocmmffjanhfknpfdfeib";
export const FIREFOX_EXTENSION_DIR = join(ROOT, "extension/.output/firefox-mv3");
export const FIREFOX_EXTENSION_ID = "rs-pass@rs-pass.dev";
const PASSWORD = "e2e master password";
/** The e2e desktop denies pairing with this code (`apps/desktop/src-tauri/src/e2e.rs`). */
export const DENIED_PAIR_CODE = "000000";
export const LOGIN = { title: "E2E Login", username: "e2e-user", password: "Corr3ct-E2E-pass" };
/** Logins on the served origin with a non-default URL rule (`--url <url>::<rule>`). */
export const RULE_LOGINS = [
  { title: "Rule never", path: "/never/", rule: "never" },
  { title: "Rule exact", path: "/exact/page", rule: "exact" },
  { title: "Rule starts-with", path: "/app/", rule: "starts-with" },
] as const;
const TOTP = "otpauth://totp/E2E?secret=JBSWY3DPEHPK3PXP";

/** 500 inputs: a login form and 498 form-less text fields (focus handler cost, PERF-25). */
const MANY_INPUTS = `<form><input name="username" autocomplete="username">
  <input name="password" type="password"></form>${Array.from(
    { length: 498 },
    (_, i) => `<input name="field${i}" aria-label="Field ${i}">`,
  ).join("")}`;

const PAGES: Record<string, string> = {
  "/many": MANY_INPUTS,
  "/login": `<form><input name="username" autocomplete="username">
    <input name="password" type="password" autocomplete="current-password"><button>Sign in</button></form>`,
  "/signup": `<form action="/signup"><input name="email" type="email" autocomplete="email">
    <input name="password" type="password"><input name="password_confirm" type="password">
    <button>Create account</button></form>`,
  "/step1": `<form action="/step2"><input name="identifier" type="text"><button>Next</button></form>`,
  "/step2": `<form action="/step2"><input name="Passwd" type="password"><button>Next</button></form>`,
  "/otp": `<form><input name="code" autocomplete="one-time-code" inputmode="numeric" maxlength="6">
    <button>Verify</button></form>`,
  "/webauthn": `<button id="register">Register</button><button id="login">Sign in</button>
    <button id="conditional">Use autofill</button><input id="account" autocomplete="username webauthn">
    <output id="reg"></output><output id="auth"></output><output id="conditional-result"></output><script>
    const bytes = (s) => new TextEncoder().encode(s);
    const embedded = self !== top;
    let registered;
    const scoped = () => embedded && registered ? { allowCredentials: [{ id: registered, type: "public-key" }] } : {};
    const show = (el, cred) => {
      if (el === "reg") registered = cred.rawId;
      const client = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
      document.getElementById(el).textContent = JSON.stringify({ id: cred.id,
        isCredential: cred instanceof PublicKeyCredential, type: client.type, origin: client.origin, cross: client.crossOrigin, top: client.topOrigin });
    };
    document.getElementById("register").onclick = async () => show("reg", await navigator.credentials.create({
      publicKey: { challenge: bytes("register-challenge"), rp: { name: "E2E RP" },
        user: { id: bytes(embedded ? "framed-user" : "user-1"), name: embedded ? "framed@e2e" : "alice@e2e", displayName: "Alice" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required" } } }));
    document.getElementById("login").onclick = async () => show("auth", await navigator.credentials.get({
      publicKey: { challenge: bytes("login-challenge"), ...scoped() } }));
    document.getElementById("conditional").onclick = async () => {
      try {
        show("conditional-result", await navigator.credentials.get({
          mediation: "conditional", publicKey: { challenge: bytes("conditional-challenge"), ...scoped() } }));
      } catch (error) { document.getElementById("conditional-result").textContent = error.name; }
    };
    </script>`,
};

export interface Env {
  scratch: string;
  data: string;
  origin: string;
  server: Server;
  /** Same host, other port: a cross-origin frame the `domain` rule of {@link LOGIN} matches. */
  frameServer: Server;
  desktop: ChildProcess;
}

function serve(extra: Record<string, string> = {}): Promise<{ server: Server; origin: string }> {
  const pages = { ...PAGES, ...extra };
  const server = createServer((req, res) => {
    res.setHeader("content-type", "text/html");
    const path = (req.url ?? "").split("?")[0] ?? "";
    // A submitted step 1 (`/step2?identifier=…`) shows step 2; other GET submits show no form.
    const page = path === "/step2" || !req.url?.includes("?") ? pages[path] : "";
    res.end(`<!doctype html><title>e2e</title>${page ?? ""}`);
  });
  return new Promise((ok) =>
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      ok({ server, origin: `http://127.0.0.1:${port}` });
    }),
  );
}

function cli(data: string, args: string[], stdin: string): string {
  return execFileSync(join(BIN, "rs-pass"), ["--password-stdin", "--no-keystore", ...args], {
    input: stdin,
    env: { ...process.env, RS_PASS_DATA_DIR: data, RS_PASS_VAULT: join(data, "vault.rspass") },
  }).toString();
}

/** Two logins for the username-first pages, on the `localhost` name of the server. */
export const STEP_LOGINS = [
  { title: "Step Alpha", username: "alpha-user", password: "Alpha-pass-1" },
  { title: "Step Beta", username: "beta-user", password: "Beta-pass-2" },
];

export const stepOrigin = (origin: string) => origin.replace("127.0.0.1", "localhost");

/** Scratch vault: one login (password + TOTP) for the served origin, two for `stepOrigin`. */
function seedVault(scratch: string, data: string, origin: string): string {
  const kit = join(scratch, "kit.txt");
  cli(data, ["init", "--kit", kit], `${PASSWORD}\n`);
  const secretKey = readFileSync(kit, "utf8").match(/RP1(-[A-Z2-7]+){5}/)?.[0];
  if (!secretKey) throw new Error("no Secret Key in Emergency Kit");
  const passwordFile = join(scratch, "password.txt");
  writeFileSync(passwordFile, LOGIN.password);
  const add = ["add", "login", "--title", LOGIN.title, "--username", LOGIN.username];
  const more = ["--url", origin, "--otpauth", TOTP, "--from-file", `password=${passwordFile}`];
  cli(data, [...add, ...more], `${PASSWORD}\n${secretKey}\n`);
  for (const step of STEP_LOGINS) {
    writeFileSync(passwordFile, step.password);
    const args = ["add", "login", "--title", step.title, "--username", step.username];
    const url = ["--url", stepOrigin(origin), "--from-file", `password=${passwordFile}`];
    cli(data, [...args, ...url], `${PASSWORD}\n${secretKey}\n`);
  }
  for (const r of RULE_LOGINS) {
    const args = ["add", "login", "--title", r.title, "--url", `${origin}${r.path}::${r.rule}`];
    cli(data, args, `${PASSWORD}\n${secretKey}\n`);
  }
  // Auto-lock counts OS-wide idle time; headless browsers send no real input, so on a host
  // nobody touches the desktop would lock mid-run (prompts then say "Unlock rs-pass").
  cli(data, ["settings", "set", "auto-lock", "0"], `${PASSWORD}\n${secretKey}\n`);
  return secretKey;
}

function startDesktop(data: string, secretKey: string): Promise<ChildProcess> {
  const desktop = spawn(join(BIN, "rs-pass-desktop"), [], {
    env: {
      ...process.env,
      RS_PASS_DATA_DIR: data,
      RS_PASS_VAULT: join(data, "vault.rspass"),
      RS_PASS_E2E_PASSWORD: PASSWORD,
      RS_PASS_E2E_SECRET_KEY: secretKey,
    },
    stdio: ["ignore", "pipe", "inherit"],
  });
  return new Promise((ok, fail) => {
    const timer = setTimeout(() => fail(new Error("desktop did not unlock")), 90_000);
    desktop.stdout?.on("data", (chunk: Buffer) => {
      const line = chunk.toString();
      if (line.includes("rs-pass-e2e: unlocked")) {
        clearTimeout(timer);
        ok(desktop);
      } else if (line.includes("rs-pass-e2e: unlock failed")) fail(new Error(line));
    });
    desktop.on("exit", (code) => fail(new Error(`desktop exited: ${code}`)));
  });
}

function writeHostManifest(dir: string, allowed: Record<string, string[]>): void {
  mkdirSync(dir, { recursive: true });
  const manifest = {
    name: "dev.rs_pass.bridge",
    description: "rs-pass desktop bridge (e2e)",
    path: join(BIN, "rs-pass-native-host"),
    type: "stdio",
    ...allowed,
  };
  writeFileSync(join(dir, "dev.rs_pass.bridge.json"), JSON.stringify(manifest));
}

/** Chromium looks for user-level hosts in `<user-data-dir>/NativeMessagingHosts`. */
export function installHost(userDataDir: string): void {
  writeHostManifest(join(userDataDir, "NativeMessagingHosts"), {
    allowed_origins: [`chrome-extension://${EXTENSION_ID}/`],
  });
}

/** Firefox on Linux reads user-level hosts only from `$HOME/.mozilla/native-messaging-hosts`. */
export function installFirefoxHost(home: string): void {
  writeHostManifest(join(home, ".mozilla/native-messaging-hosts"), {
    allowed_extensions: [FIREFOX_EXTENSION_ID],
  });
}

export async function setUp(): Promise<Env> {
  const scratch = mkdtempSync(join(tmpdir(), "rs-pass-e2e-"));
  const data = join(scratch, "data");
  mkdirSync(data, { recursive: true });
  const frame = await serve();
  const framed = `<iframe src="${frame.origin}/login" width="600" height="200"></iframe>`;
  const rp = new URL("/webauthn", frame.origin);
  rp.hostname = "localhost";
  const embed = (allow: string) =>
    `<iframe src="${rp.href}" allow="${allow}" width="600" height="300"></iframe>`;
  const { server, origin } = await serve({
    "/framed": framed,
    "/framed-passkeys": embed("publickey-credentials-create *; publickey-credentials-get *"),
    "/blocked-passkeys": embed(
      "publickey-credentials-create 'none'; publickey-credentials-get 'none'",
    ),
  });
  const secretKey = seedVault(scratch, data, origin);
  const desktop = await startDesktop(data, secretKey);
  return { scratch, data, origin, server, frameServer: frame.server, desktop };
}

export function tearDown(env: Env | undefined): void {
  if (!env) return;
  env.desktop.kill();
  env.server.close();
  env.frameServer.close();
  rmSync(env.scratch, { recursive: true, force: true });
}
