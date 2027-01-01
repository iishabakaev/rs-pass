// SPDX-License-Identifier: MPL-2.0

import { execute } from "../../../.github/actions/connect-exec/process.mjs";
import { childEnvironment, configuration, JobError } from "./configuration.mjs";

export async function run(env, signal) {
  const { client, fields, args, commandTimeoutMs } = configuration(env);
  const childEnv = childEnvironment(env);
  try {
    let bytes = 0;
    for (const [name, vault, item, field] of fields) {
      const value = await client.read(vault, item, field, { signal });
      bytes += Buffer.byteLength(value, "utf8");
      if (value.includes("\0") || bytes > 16 * 1024 * 1024) throw new JobError();
      childEnv[name] = value;
    }
    return await execute(args, childEnv, signal, commandTimeoutMs);
  } finally {
    client.close();
  }
}
