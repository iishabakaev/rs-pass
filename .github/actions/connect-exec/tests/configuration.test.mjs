// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { Writable } from "node:stream";
import test from "node:test";
import { configuration } from "../configuration.mjs";
import { run } from "../run.mjs";
import { environment, respond, server } from "./fixture.mjs";

test("all configuration is checked before masks, network or child startup", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const tuple = ["A", "vault", "item", "password"];
  const cases = [
    { GITHUB_ACTIONS: "false" },
    { GITHUB_ACTIONS: undefined },
    { INPUT_BINDINGS: "{}" },
    { INPUT_BINDINGS: "[]" },
    ...[
      "INPUT_TOKEN",
      "input_other",
      "rs_pass_service_token",
      "Rs_Pass_Connect_Token",
      "9BAD",
      "a-b",
      "A".repeat(129),
    ].map((name) => ({ INPUT_BINDINGS: JSON.stringify([[name, "vault", "item", "field"]]) })),
    { INPUT_BINDINGS: JSON.stringify([tuple, tuple]) },
    { INPUT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "..", "field"]]) },
    { INPUT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "item", "\ud800"]]) },
    { INPUT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "item"]]) },
    {
      INPUT_BINDINGS: JSON.stringify(
        Array.from({ length: 65 }, (_v, i) => [`A${i}`, "v", "i", "f"]),
      ),
    },
    { INPUT_BINDINGS: JSON.stringify([["A", "v".repeat(4097), "i", "f"]]) },
    { INPUT_BINDINGS: " ".repeat(256 * 1024 + 1) },
    ...[
      "{}",
      "[]",
      '["relative"]',
      '["/bin/echo","\\u0000"]',
      '["/bin/echo","\\ud800"]',
      JSON.stringify(["/bin/echo", ...Array(128).fill("")]),
      JSON.stringify(["/bin/echo", "x".repeat(256 * 1024)]),
    ].map((INPUT_COMMAND) => ({ INPUT_COMMAND })),
    { "INPUT_ALLOW-HTTP": "TRUE" },
    { "INPUT_ALLOW-HTTP": "false" },
    ...["0", "-1", "1.2", "Infinity", "01", "86400001", ""].map((value) => ({
      "INPUT_COMMAND-TIMEOUT-MS": value,
    })),
    { "INPUT_REQUEST-TIMEOUT-MS": "2147483648" },
    { INPUT_CA: "not a certificate" },
    { INPUT_CA: "a".repeat(1024 * 1024 + 1) },
    { INPUT_TOKEN: "rsst1-not-a-client-token" },
    { INPUT_ENDPOINT: `${fixture.endpoint}/` },
  ];
  for (const overrides of cases) {
    let writes = 0;
    const output = new Writable({
      write(_chunk, _encoding, done) {
        writes++;
        done();
      },
    });
    await assert.rejects(
      run(environment(fixture.endpoint, overrides), new AbortController().signal, output),
      { message: "rs-pass connect action failed" },
    );
    assert.equal(writes, 0);
  }
  assert.equal(fixture.requests.length, 0);
  for (const [platform, version] of [
    ["freebsd", "24.22.0"],
    ["linux", "24.21.0"],
    ["darwin", "23.9.0"],
  ]) {
    assert.throws(() => configuration(environment(fixture.endpoint), platform, version), {
      message: "rs-pass connect action failed",
    });
  }
});
