import assert from "node:assert/strict";
import test from "node:test";
import { CancelledError, Client, HTTPError, TimeoutError } from "../index.mjs";
import { CA, deferred, respond, server, TOKEN } from "./fixture.mjs";

test("all redirect statuses refuse same-host, cross-host and HTTPS downgrade without forwarding tokens", async (t) => {
  const target = await server(t, (_request, response) => respond(response));
  let location;
  let status;
  const source = await server(
    t,
    (_request, response) => {
      response.writeHead(status, { Location: location, "Content-Length": "999999999" });
      response.flushHeaders();
    },
    { certificate: "test-server.pem" },
  );
  const client = new Client(source.endpoint, TOKEN, { ca: CA, timeoutMs: 1000 });
  for (status of [301, 302, 303, 307, 308]) {
    for (location of [
      `${source.endpoint}/same-host`,
      "https://other-host.invalid/secrets",
      `${target.endpoint}/downgrade`,
    ]) {
      await assert.rejects(client.read("v", "i", "f"), (error) => {
        assert.ok(error instanceof HTTPError);
        assert.equal(error.status, status);
        return true;
      });
    }
  }
  assert.equal(source.requests.length, 15);
  assert.equal(target.requests.length, 0);
  client.close();
});

test("AbortSignal cancels before I/O, at stalled headers and after partial body without exposing reason", async (t) => {
  const received = deferred();
  let response;
  const fixture = await server(t, (_request, current) => {
    response = current;
    received.resolve();
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 5000 });
  const before = new AbortController();
  before.abort(new Error("private-abort-reason"));
  await assert.rejects(client.read("v", "i", "f", { signal: before.signal }), CancelledError);
  assert.equal(fixture.requests.length, 0);
  const controller = new AbortController();
  const headers = assert.rejects(
    client.read("v", "i", "f", { signal: controller.signal }),
    (error) => {
      assert.ok(error instanceof CancelledError);
      assert.equal(error.cause, undefined);
      assert.ok(!String(error).includes("private-abort-reason"));
      return true;
    },
  );
  await received.promise;
  const closed = new Promise((resolve) => response.on("close", resolve));
  controller.abort("private-abort-reason");
  await headers;
  await closed;
  client.close();

  const written = deferred();
  const bodyFixture = await server(t, (_request, current) => {
    current.writeHead(200, { "Content-Length": "1000" });
    current.write('{"value":"partial', () => written.resolve());
  });
  const bodyClient = new Client(bodyFixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 5000 });
  const bodyController = new AbortController();
  const body = assert.rejects(
    bodyClient.read("v", "i", "f", { signal: bodyController.signal }),
    CancelledError,
  );
  await written.promise;
  bodyController.abort("another-private-reason");
  await body;
  assert.equal(bodyFixture.requests.length, 1);
  bodyClient.close();
});

test("whole-request timeout covers stalled headers and body and closes each connection", {
  timeout: 5000,
}, async (t) => {
  for (const partialBody of [false, true]) {
    const received = deferred();
    const closed = deferred();
    const fixture = await server(t, (_request, response) => {
      response.on("close", () => closed.resolve());
      if (partialBody) {
        response.writeHead(200, { "Content-Length": "1000" });
        response.write('{"value":"partial');
      }
      received.resolve();
    });
    const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 100 });
    const request = assert.rejects(client.read("v", "i", "f"), TimeoutError);
    await received.promise;
    await request;
    await closed.promise;
    assert.equal(fixture.requests.length, 1);
    client.close();
  }
});

test("whole-request timer expires even while the peer continuously makes body progress", {
  timeout: 5000,
}, async (t) => {
  let writes = 0;
  const fixture = await server(t, (_request, response) => {
    response.writeHead(200);
    response.write('{"value":"');
    const progress = () => {
      if (response.destroyed || response.writableEnded) return;
      writes += 1;
      response.write("s", () => setImmediate(progress));
    };
    progress();
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 100 });
  await assert.rejects(client.read("v", "i", "f"), TimeoutError);
  assert.ok(writes > 1);
  assert.equal(fixture.requests.length, 1);
  client.close();
});
