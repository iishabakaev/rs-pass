// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { child, environment, launch, respond, server, TOKEN } from "./fixture.mjs";

const failure = "rs-pass connect GitLab job failed\n";

test("complete environment uses literal refs/arguments without wrapper output or inherited inputs", {
  timeout: 10000,
}, async (t) => {
  const value = "value%\r\n::error::literal '$(echo bad)'";
  const fixture = await server(t, (_request, response, count) =>
    respond(response, JSON.stringify({ value: count === 1 ? value : "" })),
  );
  const args = [
    "space value",
    "$(touch /never-executed)",
    "a;b",
    "",
    "'quoted'",
    'quote"value',
    "trailing\\",
    "line\nbreak",
  ];
  const result = await launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_BINDINGS: JSON.stringify([
        ["DB_PASSWORD", "vault/a", "item%2F", "custom!'()"],
        ["EMPTY_VALUE", "vault", "item", "empty"],
      ]),
      RS_PASS_CONNECT_COMMAND: JSON.stringify([process.execPath, child, "inspect", ...args]),
      TEST_INHERITED: "kept",
      CI_PROJECT_ID: "42",
      DB_PASSWORD: "old",
      INPUT_UNRELATED: "remove",
      input_lowercase: "remove",
      RS_PASS_SERVICE_TOKEN: "parent-service-token",
      rs_pass_other: "parent-private-input",
      rs_pass_connect_token: "parent-connect-token",
    }),
  ).result;
  assert.equal(result.code, 0);
  assert.equal(result.stderr, "");
  const lines = result.stdout.trimEnd().split("\n");
  assert.equal(lines.length, 2, "only child output reaches stdout");
  assert.match(lines[0], /^::fixture-child::[0-9]+$/);
  assert.deepEqual(JSON.parse(lines[1].slice("::fixture-result::".length)), {
    args,
    password: value,
    empty: "",
    inherited: "kept",
    ci: "42",
    gitlab: "true",
    privateInputs: [],
  });
  assert.doesNotMatch(
    result.stdout,
    /::add-mask::|parent-service-token|parent-private-input|parent-connect-token/,
  );
  assert.deepEqual(
    fixture.requests.map((request) => request.path),
    ["/v1/secrets/vault%2Fa/item%252F/custom%21%27%28%29", "/v1/secrets/vault/item/empty"],
  );
  assert.ok(
    fixture.requests.every((request) => request.headers.authorization === `Bearer ${TOKEN}`),
  );
});

test("late HTTP or grammar failure produces no child, secret or mask protocol", {
  timeout: 10000,
}, async (t) => {
  for (const [status, body] of [
    [403, "server secret"],
    [200, '{"value":null}'],
  ]) {
    const fixture = await server(t, (_request, response, count) =>
      respond(
        response,
        count === 1 ? '{"value":"first-secret"}' : body,
        count === 1 ? 200 : status,
      ),
    );
    const result = await launch(
      t,
      environment(fixture.endpoint, {
        RS_PASS_CONNECT_BINDINGS: JSON.stringify([
          ["A", "vault", "item", "first"],
          ["B", "vault", "item", "last"],
        ]),
      }),
    ).result;
    assert.equal(result.code, 1);
    assert.equal(result.stderr, failure);
    assert.equal(result.stdout, "");
    assert.equal(fixture.requests.length, 2);
  }
});

test("NUL and cumulative UTF-8 overflow discard all fields without child or plaintext output", {
  timeout: 10000,
}, async (t) => {
  for (const values of [
    ["secret\0suffix"],
    ["é".repeat(4 * 1024 * 1024), "x".repeat(8 * 1024 * 1024 + 1)],
  ]) {
    const fixture = await server(t, (_request, response, count) =>
      respond(response, JSON.stringify({ value: values[count - 1] })),
    );
    const result = await launch(
      t,
      environment(fixture.endpoint, {
        RS_PASS_CONNECT_BINDINGS: JSON.stringify(
          values.map((_value, index) => [`VALUE_${index}`, "vault", "item", String(index)]),
        ),
      }),
    ).result;
    assert.equal(result.code, 1);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, failure);
    assert.equal(fixture.requests.length, values.length);
  }
});

test("numeric command exit is preserved and startup failures redact OS/configuration details", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const exited = await launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_COMMAND: JSON.stringify([process.execPath, child, "exit", "37"]),
    }),
  ).result;
  assert.equal(exited.code, 37);
  assert.equal(exited.stderr, "");
  assert.match(exited.stdout, /^::fixture-child::[0-9]+\n$/);
  const failed = await launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_COMMAND: JSON.stringify([
        process.platform === "win32"
          ? String.raw`C:\nonexistent-secret-command\never.exe`
          : "/nonexistent-secret-command/never",
      ]),
    }),
  ).result;
  assert.equal(failed.code, 1);
  assert.equal(failed.stdout, "");
  assert.equal(failed.stderr, failure);
});
