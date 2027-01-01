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
    GITLAB_CI: "true",
    CI_DEBUG_TRACE: "false",
    CI_DEBUG_SERVICES: "false",
    RS_PASS_CONNECT_ENDPOINT: endpoint,
    RS_PASS_CONNECT_TOKEN: TOKEN,
    RS_PASS_CONNECT_ALLOW_HTTP: "true",
    RS_PASS_CONNECT_REQUEST_TIMEOUT_MS: "3000",
    RS_PASS_CONNECT_COMMAND_TIMEOUT_MS: "5000",
    RS_PASS_CONNECT_BINDINGS: JSON.stringify([["DB_PASSWORD", "vault", "item", "password"]]),
    RS_PASS_CONNECT_COMMAND: JSON.stringify([process.execPath, child, "exit", "0"]),
    ...overrides,
  };
}

export function launch(t, env, controlled = false) {
  const target = controlled ? fileURLToPath(new URL("controlled.mjs", import.meta.url)) : entry;
  const job = spawn(process.execPath, [target], {
    env,
    stdio: controlled ? ["ignore", "pipe", "pipe", "ipc"] : ["ignore", "pipe", "pipe"],
  });
  let stdout = "";
  let stderr = "";
  let closed = false;
  job.stdout.setEncoding("utf8").on("data", (chunk) => {
    stdout += chunk;
  });
  job.stderr.setEncoding("utf8").on("data", (chunk) => {
    stderr += chunk;
  });
  const result = new Promise((resolve, reject) => {
    job.once("error", reject);
    job.once("close", (code, signal) => {
      closed = true;
      resolve({ code, signal, stdout, stderr });
    });
  });
  t.after(async () => {
    if (!closed) job.kill("SIGKILL");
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
        reject(new Error("fixture job ended before marker"));
      };
      const clean = () => {
        job.stdout.off("data", changed);
        job.off("close", ended);
      };
      job.stdout.on("data", changed);
      job.on("close", ended);
    });
  }
  return { job, result, waitFor };
}
