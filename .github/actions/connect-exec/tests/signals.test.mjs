// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { assertGone, child, deferred, environment, launch, respond, server } from "./fixture.mjs";

test("Unix SIGTERM aborts an admitted read before child startup", { timeout: 10000 }, async (t) => {
  const admitted = deferred();
  const disconnected = deferred();
  const fixture = await server(t, (request) => {
    request.socket.once("close", disconnected.resolve);
    admitted.resolve();
  });
  const action = launch(t, environment(fixture.endpoint));
  await admitted.promise;
  action.action.kill("SIGTERM");
  const result = await action.result;
  await disconnected.promise;
  assert.equal(result.code, 1);
  assert.equal(result.signal, null);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assert.doesNotMatch(result.stdout, /fixture-child/);
});

test("Unix SIGINT stops and waits for a direct child", { timeout: 10000 }, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const action = launch(
    t,
    environment(fixture.endpoint, {
      INPUT_COMMAND: JSON.stringify([process.execPath, child, "wait"]),
    }),
  );
  await action.waitFor("::fixture-ready::");
  action.action.kill("SIGINT");
  const result = await action.result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, "rs-pass connect action failed\n");
  assertGone(assert, result.stdout);
});
