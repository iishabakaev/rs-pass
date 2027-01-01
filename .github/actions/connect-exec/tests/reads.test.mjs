// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import { Writable } from "node:stream";
import test from "node:test";
import { run } from "../run.mjs";
import { child, environment, launch, respond, server, TOKEN } from "./fixture.mjs";

const quiet = () =>
  new Writable({
    write(_chunk, _encoding, done) {
      done();
    },
  });

test("all fields and masks precede literal command; input/token env is removed", {
  timeout: 10000,
}, async (t) => {
  const value = "value%\r\n::error::not-a-command '$(echo bad)'";
  const fixture = await server(t, (_request, response, count) =>
    respond(response, JSON.stringify({ value: count === 1 ? value : "" })),
  );
  const args = [
    "space value",
    "$(touch /never-executed)",
    "a;b",
    "",
    "'quoted'",
    'a"b',
    "trailing\\",
    "line\nbreak",
  ];
  const env = environment(fixture.endpoint, {
    INPUT_BINDINGS: JSON.stringify([
      ["DB_PASSWORD", "vault/a", "item%2F", "custom!'()"],
      ["EMPTY_VALUE", "vault", "item", "empty"],
    ]),
    INPUT_COMMAND: JSON.stringify([process.execPath, child, "inspect", ...args]),
    TEST_INHERITED: "kept",
    DB_PASSWORD: "old",
    INPUT_UNRELATED: "remove",
    input_lowercase: "remove",
    RS_PASS_SERVICE_TOKEN: "parent-service-token",
    rs_pass_connect_token: "parent-connect-token",
  });
  const result = await launch(t, env).result;
  assert.equal(result.code, 0);
  assert.equal(result.stderr, "");
  const lines = result.stdout.trimEnd().split("\n");
  assert.equal(lines[0], `::add-mask::${TOKEN}`);
  assert.equal(lines[1], `::add-mask::value%25%0D%0A::error::not-a-command '$(echo bad)'`);
  assert.match(lines[2], /^::fixture-child::[0-9]+$/);
  assert.deepEqual(JSON.parse(lines[3].slice("::fixture-result::".length)), {
    args,
    password: value,
    empty: "",
    inherited: "kept",
    inputs: [],
    tokens: [],
  });
  assert.deepEqual(
    fixture.requests.map((request) => request.path),
    ["/v1/secrets/vault%2Fa/item%252F/custom%21%27%28%29", "/v1/secrets/vault/item/empty"],
  );
  assert.ok(
    fixture.requests.every((request) => request.headers.authorization === `Bearer ${TOKEN}`),
  );
});

test("an HTTP or grammar failure in the last field never starts the child", {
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
        INPUT_BINDINGS: JSON.stringify([
          ["A", "vault", "item", "first"],
          ["B", "vault", "item", "last"],
        ]),
      }),
    ).result;
    assert.equal(result.code, 1);
    assert.equal(result.stderr, "rs-pass connect action failed\n");
    assert.doesNotMatch(result.stdout, /fixture-child|server secret/);
    assert.equal(fixture.requests.length, 2);
  }
});

test("NUL and cumulative UTF-8 value overflow fail before spawn", { timeout: 10000 }, async (t) => {
  const noStart = [process.execPath, child, "inspect"];
  for (const values of [
    ["secret\0suffix"],
    ["é".repeat(4 * 1024 * 1024), "x".repeat(8 * 1024 * 1024 + 1)],
  ]) {
    const fixture = await server(t, (_request, response, count) =>
      respond(response, JSON.stringify({ value: values[count - 1] })),
    );
    await assert.rejects(
      run(
        environment(fixture.endpoint, {
          INPUT_COMMAND: JSON.stringify(noStart),
          INPUT_BINDINGS: JSON.stringify(
            values.map((_value, index) => [`VALUE_${index}`, "vault", "item", String(index)]),
          ),
        }),
        new AbortController().signal,
        quiet(),
      ),
      { message: "rs-pass connect action failed" },
    );
    assert.equal(fixture.requests.length, values.length);
  }
});

test("normal command exit status survives; startup error is fixed and redacted", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const exited = await launch(
    t,
    environment(fixture.endpoint, {
      INPUT_COMMAND: JSON.stringify([process.execPath, child, "exit", "37"]),
    }),
  ).result;
  assert.equal(exited.code, 37);
  assert.equal(exited.stderr, "");
  const failed = await launch(
    t,
    environment(fixture.endpoint, {
      INPUT_COMMAND: JSON.stringify([
        process.platform === "win32"
          ? "Z:\\nonexistent-secret-command\\never.exe"
          : "/nonexistent-secret-command/never",
      ]),
    }),
  ).result;
  assert.equal(failed.code, 1);
  assert.equal(failed.stderr, "rs-pass connect action failed\n");
  assert.doesNotMatch(
    failed.stdout + failed.stderr,
    /nonexistent-secret-command|ENOENT|Error:|stack/,
  );
});
