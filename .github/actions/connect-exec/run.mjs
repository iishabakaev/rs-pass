// SPDX-License-Identifier: MPL-2.0

import { ActionError, childEnvironment, configuration } from "./configuration.mjs";
import { execute } from "./process.mjs";

export function mask(value, output) {
  if (!value) return Promise.resolve();
  const escaped = value.replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
  return new Promise((resolve, reject) => {
    output.write(`::add-mask::${escaped}\n`, (error) =>
      error ? reject(new ActionError()) : resolve(),
    );
  });
}

export async function run(env, signal, output = process.stdout) {
  const { client, fields, args, commandTimeoutMs } = configuration(env);
  const childEnv = childEnvironment(env);
  try {
    await mask(env.INPUT_TOKEN, output);
    let bytes = 0;
    for (const [name, vault, item, field] of fields) {
      const value = await client.read(vault, item, field, { signal });
      bytes += Buffer.byteLength(value, "utf8");
      if (value.includes("\0") || bytes > 16 * 1024 * 1024) throw new ActionError();
      await mask(value, output);
      childEnv[name] = value;
    }
    return await execute(args, childEnv, signal, commandTimeoutMs);
  } finally {
    client.close();
  }
}
