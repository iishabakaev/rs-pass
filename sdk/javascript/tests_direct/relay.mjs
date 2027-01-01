// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { DirectClient, DirectError } from "../direct.mjs";

const {
  RS_PASS_TEST_WASM_JS: bindingsPath,
  RS_PASS_TEST_TOKEN_FILE: file,
  RS_PASS_TEST_VAULT: vault,
  RS_PASS_TEST_ITEM: item,
  RS_PASS_TEST_EXPECT: expected,
} = process.env;
const bindingsURL = pathToFileURL(bindingsPath);
const bindings = await import(bindingsURL);
await bindings.default({
  module_or_path: await readFile(new URL("./web_vault_bg.wasm", bindingsURL)),
});
const client = new DirectClient((await readFile(file, "utf8")).trim(), bindings);
try {
  assert.deepEqual(client.vaults(), [vault]);
  if (expected === "#failure") {
    await assert.rejects(client.read(vault, item, "password"), DirectError);
  } else {
    await assert.rejects(client.read(vault, item, "missing"), DirectError);
    assert.equal(await client.read(vault, item, "password"), expected);
  }
} finally {
  client.close();
}
await assert.rejects(client.read(vault, item, "password"), DirectError);
