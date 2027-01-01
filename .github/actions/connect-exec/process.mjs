// SPDX-License-Identifier: MPL-2.0

import { spawn } from "node:child_process";
import { addAbortListener } from "node:events";
import { ActionError } from "./configuration.mjs";

export function execute(args, env, signal, timeoutMs) {
  if (signal.aborted) throw new ActionError();
  return new Promise((resolve, reject) => {
    const child = spawn(args[0], args.slice(1), {
      env,
      shell: false,
      stdio: ["ignore", "inherit", "inherit"],
    });
    let stopped = false;
    let killTimer;
    const stop = () => {
      if (stopped) return;
      stopped = true;
      child.kill("SIGTERM");
      if (process.platform !== "win32") {
        killTimer = setTimeout(() => child.kill("SIGKILL"), 1000);
      }
    };
    const subscription = addAbortListener(signal, stop);
    const timer = setTimeout(stop, timeoutMs);
    child.on("error", stop);
    child.once("close", (code, childSignal) => {
      clearTimeout(timer);
      clearTimeout(killTimer);
      subscription[Symbol.dispose]();
      if (stopped || childSignal || !Number.isInteger(code)) reject(new ActionError());
      else resolve(code);
    });
  });
}
