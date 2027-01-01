// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { configuration } from "../configuration.mjs";
import { run } from "../run.mjs";
import { environment, launch, respond, server } from "./fixture.mjs";

const failure = { message: "rs-pass connect GitLab job failed" };

test("every input and late binding is validated before reading or starting a child", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const tuple = ["A", "vault", "item", "password"];
  const cases = [
    { GITLAB_CI: "false" },
    { GITLAB_CI: undefined },
    { RS_PASS_CONNECT_BINDINGS: "{}" },
    { RS_PASS_CONNECT_BINDINGS: "[]" },
    ...[
      "RS_PASS_CONNECT_TOKEN",
      "rs_pass_other",
      "CI_JOB_TOKEN",
      "ci_other",
      "INPUT_TOKEN",
      "input_other",
      "GiTlAb_Ci",
      "9BAD",
      "a-b",
      "A".repeat(129),
    ].map((name) => ({ RS_PASS_CONNECT_BINDINGS: JSON.stringify([[name, "v", "i", "f"]]) })),
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([tuple, tuple]) },
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "..", "field"]]) },
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "item", "\ud800"]]) },
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "item"]]) },
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([tuple, ["B", "vault", "item", 0]]) },
    {
      RS_PASS_CONNECT_BINDINGS: JSON.stringify(
        Array.from({ length: 65 }, (_v, i) => [`A${i}`, "v", "i", "f"]),
      ),
    },
    { RS_PASS_CONNECT_BINDINGS: JSON.stringify([["A", "v".repeat(4097), "i", "f"]]) },
    { RS_PASS_CONNECT_BINDINGS: " ".repeat(256 * 1024 + 1) },
    ...[
      "{}",
      "[]",
      '["relative"]',
      '["/bin/echo","\\u0000"]',
      '["/bin/echo","\\ud800"]',
      JSON.stringify(["/bin/echo", ...Array(128).fill("")]),
      JSON.stringify(["/bin/echo", "x".repeat(256 * 1024)]),
    ].map((RS_PASS_CONNECT_COMMAND) => ({ RS_PASS_CONNECT_COMMAND })),
    { RS_PASS_CONNECT_ALLOW_HTTP: "TRUE" },
    { RS_PASS_CONNECT_ALLOW_HTTP: "false" },
    ...["0", "-1", "1.2", "Infinity", "01", "86400001", ""].map((value) => ({
      RS_PASS_CONNECT_COMMAND_TIMEOUT_MS: value,
    })),
    { RS_PASS_CONNECT_REQUEST_TIMEOUT_MS: "2147483648" },
    { RS_PASS_CONNECT_CA: "not a certificate" },
    { RS_PASS_CONNECT_CA: "a".repeat(1024 * 1024 + 1) },
    { RS_PASS_CONNECT_TOKEN: "rsst1-not-a-client-token" },
    { RS_PASS_CONNECT_ENDPOINT: `${fixture.endpoint}/` },
  ];
  for (const overrides of cases) {
    await assert.rejects(
      run(environment(fixture.endpoint, overrides), new AbortController().signal),
      failure,
    );
  }
  assert.equal(fixture.requests.length, 0);
  for (const [platform, version] of [
    ["freebsd", "24.22.0"],
    ["linux", "24.21.0"],
    ["darwin", "23.9.0"],
  ]) {
    assert.throws(() => configuration(environment(fixture.endpoint), platform, version), failure);
  }
});

test("runner debug flags refuse before network and omit every input from errors", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  for (const name of ["CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"]) {
    for (const value of ["true", "TRUE", "1", "t", "False", " secret-debug-value "]) {
      const result = await launch(t, environment(fixture.endpoint, { [name]: value })).result;
      assert.equal(result.code, 1);
      assert.equal(result.stdout, "");
      assert.equal(result.stderr, `${failure.message}\n`);
    }
  }
  assert.equal(fixture.requests.length, 0);
  for (const value of [undefined, "", "false"]) {
    const config = configuration(
      environment(fixture.endpoint, { CI_DEBUG_TRACE: value, CI_DEBUG_SERVICES: value }),
    );
    config.client.close();
  }
});
