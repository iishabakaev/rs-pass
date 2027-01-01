// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { assertGone, child, deferred, environment, launch, respond, server } from "./fixture.mjs";

test("cancellation aborts an admitted network read without starting a child", {
  timeout: 10000,
}, async (t) => {
  const admitted = deferred();
  const disconnected = deferred();
  const fixture = await server(t, (request) => {
    request.socket.once("close", disconnected.resolve);
    admitted.resolve();
  });
  const action = launch(t, environment(fixture.endpoint), true);
  await admitted.promise;
  action.action.send("cancel");
  const result = await action.result;
  await disconnected.promise;
  assert.equal(result.code, 1);
  assert.equal(result.signal, null);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assert.doesNotMatch(result.stdout, /fixture-child/);
});

test("request deadline rejects stalled headers with no child", { timeout: 10000 }, async (t) => {
  const fixture = await server(t, () => {});
  const result = await launch(
    t,
    environment(fixture.endpoint, { "INPUT_REQUEST-TIMEOUT-MS": "100" }),
  ).result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assert.doesNotMatch(result.stdout, /fixture-child/);
  assert.equal(fixture.requests.length, 1);
});

test("cancellation terminates and waits for a running direct child", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const action = launch(
    t,
    environment(fixture.endpoint, {
      INPUT_COMMAND: JSON.stringify([process.execPath, child, "wait"]),
    }),
    true,
  );
  await action.waitFor("::fixture-ready::");
  action.action.send("cancel");
  const result = await action.result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assertGone(assert, result.stdout);
});

test("command timeout kills a SIGTERM-resistant direct child before returning", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const action = launch(
    t,
    environment(fixture.endpoint, {
      INPUT_COMMAND: JSON.stringify([process.execPath, child, "ignore-term"]),
      "INPUT_COMMAND-TIMEOUT-MS": "300",
    }),
  );
  await action.waitFor("::fixture-ready::");
  const result = await action.result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assertGone(assert, result.stdout);
});
