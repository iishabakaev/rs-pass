import { type ChildProcess, spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const ROOT = resolve(import.meta.dirname, "../../..");
export const BIN = process.env.RS_PASS_E2E_BIN_DIR ?? join(ROOT, "target/debug");
export const DRIVER_PORT = 4444;
export const PASSWORD = "e2e master password 42";
/** Screenshots of failed tests. */
export const ARTIFACTS = join(ROOT, "target/e2e-desktop-artifacts");

interface Session {
  scratch: string;
  xvfb: ChildProcess;
  driver: ChildProcess;
}

let session: Session | undefined;
const SCRATCH_ENV = "RS_PASS_E2E_SCRATCH";

/** Scratch dir of the running spec: `data/` (desktop), `sync/` (folder), `cli/` (second device), `xdg/` (webview). */
export function scratch(): string {
  // Specs load their own copy of this module; the session lives in the config's copy.
  const dir = process.env[SCRATCH_ENV];
  if (!dir) throw new Error("no session");
  return dir;
}

/** Own X server per spec: fresh OS idle time, so auto-lock never fires mid-test. */
function startXvfb(): Promise<{ xvfb: ChildProcess; display: string }> {
  const xvfb = spawn(
    "Xvfb",
    ["-displayfd", "3", "-screen", "0", "1280x1024x24", "-nolisten", "tcp"],
    {
      stdio: ["ignore", "ignore", "inherit", "pipe"],
    },
  );
  return new Promise((ok, fail) => {
    xvfb.stdio[3]?.once("data", (chunk: Buffer) =>
      ok({ xvfb, display: `:${chunk.toString().trim()}` }),
    );
    xvfb.once("exit", (code) => fail(new Error(`Xvfb exited: ${code}`)));
  });
}

function waitForPort(port: number, deadline: number): Promise<void> {
  return new Promise((ok, fail) => {
    const attempt = () => {
      const socket = connect(port, "127.0.0.1");
      socket.once("connect", () => {
        socket.end();
        ok();
      });
      socket.once("error", () => {
        socket.destroy();
        if (Date.now() > deadline) fail(new Error(`port ${port} not listening`));
        else setTimeout(attempt, 100);
      });
    };
    attempt();
  });
}

/** wdio `beforeSession`: fresh data dir, X server and tauri-driver for the next spec. */
export async function startSession(): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), "rs-pass-desktop-e2e-"));
  for (const sub of ["data", "sync", "cli", "xdg"]) mkdirSync(join(dir, sub));
  mkdirSync(ARTIFACTS, { recursive: true });
  const { xvfb, display } = await startXvfb();
  // tauri-driver -> WebKitWebDriver -> app: the app inherits this environment.
  const driver = spawn("tauri-driver", ["--port", String(DRIVER_PORT)], {
    env: {
      ...process.env,
      DISPLAY: display,
      RS_PASS_DATA_DIR: join(dir, "data"),
      RS_PASS_VAULT: join(dir, "data/vault.rspass"),
      RS_PASS_E2E_SYNC_FOLDER: join(dir, "sync"),
      // Fresh webview storage too (localStorage holds the UI language).
      XDG_DATA_HOME: join(dir, "xdg/data"),
      XDG_CACHE_HOME: join(dir, "xdg/cache"),
      XDG_CONFIG_HOME: join(dir, "xdg/config"),
      // Software rendering under Xvfb; no accessibility bus in containers.
      WEBKIT_DISABLE_COMPOSITING_MODE: "1",
      WEBKIT_DISABLE_DMABUF_RENDERER: "1",
      NO_AT_BRIDGE: "1",
    },
    stdio: ["ignore", "inherit", "inherit"],
  });
  session = { scratch: dir, xvfb, driver };
  process.env[SCRATCH_ENV] = dir;
  await waitForPort(DRIVER_PORT, Date.now() + 20_000);
}

/** wdio `afterSession`. */
export function stopSession(): void {
  if (!session) return;
  session.driver.kill();
  session.xvfb.kill();
  rmSync(session.scratch, { recursive: true, force: true });
  session = undefined;
}

/** CLI as a second device with its own data dir; `stdin` per `--password-stdin` line order. */
export function cli(args: string[], stdin: string): string {
  return cliOutput(args, stdin).stdout;
}

/** `cli` with stderr too (safety number, hints); throws on a non-zero exit. `data`: another
 * device's data dir, e.g. the app's `data/`. */
export function cliOutput(
  args: string[],
  stdin: string,
  data = join(scratch(), "cli"),
): { stdout: string; stderr: string } {
  const run = spawnSync(join(BIN, "rs-pass"), ["--password-stdin", "--no-keystore", ...args], {
    input: stdin,
    encoding: "utf8",
    env: { ...process.env, RS_PASS_DATA_DIR: data, RS_PASS_VAULT: join(data, "vault.rspass") },
  });
  if (run.status !== 0)
    throw new Error(`rs-pass ${args.join(" ")}: exit ${run.status}\n${run.stderr}`);
  return { stdout: run.stdout, stderr: run.stderr };
}

/** Secret Key from an Emergency Kit printed by `init` or `account rekey`. */
export function secretKeyOf(kit: string): string {
  const key = kit.match(/RP1(-[A-Z2-7]+){5}/)?.[0];
  if (!key) throw new Error("no Secret Key in the kit output");
  return key;
}
