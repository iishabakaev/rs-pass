// SPDX-License-Identifier: MPL-2.0

// IPC drives AbortController on every OS; process.kill is unconditional on Windows.
import { run } from "../run.mjs";

const controller = new AbortController();
const cancel = () => controller.abort();
process.on("message", cancel);
try {
  process.exitCode = await run(process.env, controller.signal);
} catch {
  process.stderr.write("rs-pass connect GitLab job failed\n");
  process.exitCode = 1;
} finally {
  process.removeListener("message", cancel);
  process.disconnect();
}
