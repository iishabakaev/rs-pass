// SPDX-License-Identifier: MPL-2.0

import { run } from "./run.mjs";

const controller = new AbortController();
const cancel = () => controller.abort();
process.on("SIGINT", cancel);
process.on("SIGTERM", cancel);
if (process.platform === "win32") process.on("SIGBREAK", cancel);
process.stdout.on("error", cancel);
try {
  process.exitCode = await run(process.env, controller.signal);
} catch {
  process.stderr.write("rs-pass connect action failed\n");
  process.exitCode = 1;
} finally {
  process.removeListener("SIGINT", cancel);
  process.removeListener("SIGTERM", cancel);
  if (process.platform === "win32") process.removeListener("SIGBREAK", cancel);
  process.stdout.removeListener("error", cancel);
}
