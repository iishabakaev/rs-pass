// SPDX-License-Identifier: MPL-2.0

import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

export { deferred, respond, server, TOKEN } from "../../../../sdk/javascript/tests/fixture.mjs";

import { TOKEN } from "../../../../sdk/javascript/tests/fixture.mjs";

export const entry = fileURLToPath(new URL("../index.mjs", import.meta.url));
export const child = fileURLToPath(new URL("child.mjs", import.meta.url));

export function environment(endpoint, overrides = {}) {
  return {
    ...process.env,
    GITHUB_ACTIONS: "true",
    INPUT_ENDPOINT: endpoint,
    INPUT_TOKEN: TOKEN,
    "INPUT_ALLOW-HTTP": "true",
    "INPUT_REQUEST-TIMEOUT-MS": "3000",
    "INPUT_COMMAND-TIMEOUT-MS": "5000",
    INPUT_BINDINGS: JSON.stringify([["DB_PASSWORD", "vault", "item", "password"]]),
    INPUT_COMMAND: JSON.stringify([process.execPath, child, "exit", "0"]),
    ...overrides,
  };
}

export function launch(t, env, controlled = false) {
  const executable = controlled ? fileURLToPath(new URL("controlled.mjs", import.meta.url)) : entry;
  const action = spawn(process.execPath, [executable], {
    env,
    stdio: controlled ? ["ignore", "pipe", "pipe", "ipc"] : ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let closed = false;
  action.stdout.setEncoding("utf8").on("data", (chunk) => {
    stdout += chunk;
  });
  action.stderr.setEncoding("utf8").on("data", (chunk) => {
    stderr += chunk;
  });
  const result = new Promise((resolve, reject) => {
    action.once("error", reject);
    action.once("close", (code, signal) => {
      closed = true;
      resolve({ code, signal, stdout, stderr });
    });
  });
  t.after(async () => {
    if (!closed) action.kill("SIGKILL");
    for (const match of stdout.matchAll(/::fixture-child::([0-9]+)/g)) {
      try {
        process.kill(Number(match[1]), "SIGKILL");
      } catch {}
    }
    await result;
  });
  function waitFor(marker) {
    if (stdout.includes(marker)) return Promise.resolve(stdout);
    return new Promise((resolve, reject) => {
      const changed = () => {
        if (stdout.includes(marker)) {
          clean();
          resolve(stdout);
        }
      };
      const ended = () => {
        clean();
        reject(new Error("fixture action ended before marker"));
      };
      const clean = () => {
        action.stdout.off("data", changed);
        action.off("close", ended);
      };
      action.stdout.on("data", changed);
      action.on("close", ended);
    });
  }
  return { action, result, waitFor };
}

export function assertGone(assert, stdout) {
  const pid = Number(stdout.match(/::fixture-child::([0-9]+)/)?.[1]);
  assert.ok(pid > 0, "child announced its PID");
  assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
}
