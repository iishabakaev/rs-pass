// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { child, deferred, environment, launch, respond, server } from "./fixture.mjs";

const failure = "rs-pass connect GitLab job failed\n";

function assertGone(stdout) {
  const pid = Number(stdout.match(/::fixture-child::([0-9]+)/)?.[1]);
  assert.ok(pid > 0, "child announced its PID");
  assert.throws(() => process.kill(pid, 0), { code: "ESRCH" });
}

test("cancellation aborts a pending read and waits for disconnect without child output", {
  timeout: 10000,
}, async (t) => {
  const admitted = deferred();
  const disconnected = deferred();
  const fixture = await server(t, (request) => {
    request.socket.once("close", disconnected.resolve);
    admitted.resolve();
  });
  const job = launch(t, environment(fixture.endpoint), true);
  await admitted.promise;
  job.job.send("cancel");
  const result = await job.result;
  await disconnected.promise;
  assert.equal(result.code, 1);
  assert.equal(result.signal, null);
  assert.equal(result.stderr, failure);
  assert.equal(result.stdout, "");
});

test("request deadline rejects stalled headers without child or plaintext output", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, () => {});
  const result = await launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_REQUEST_TIMEOUT_MS: "100",
    }),
  ).result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, failure);
  assert.equal(result.stdout, "");
  assert.equal(fixture.requests.length, 1);
});

test("cancellation stops and waits for the foreground direct child", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const job = launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_COMMAND: JSON.stringify([process.execPath, child, "wait"]),
    }),
    true,
  );
  await job.waitFor("::fixture-ready::");
  job.job.send("cancel");
  const result = await job.result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, failure);
  assertGone(result.stdout);
});

test("command timeout kills a SIGTERM-resistant direct child before returning", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const job = launch(
    t,
    environment(fixture.endpoint, {
      RS_PASS_CONNECT_COMMAND: JSON.stringify([process.execPath, child, "ignore-term"]),
      RS_PASS_CONNECT_COMMAND_TIMEOUT_MS: "300",
    }),
  );
  await job.waitFor("::fixture-ready::");
  const result = await job.result;
  assert.equal(result.code, 1);
  assert.equal(result.stderr, failure);
  assertGone(result.stdout);
});
