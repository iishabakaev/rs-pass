import assert from "node:assert/strict";
import test from "node:test";
import { inspect } from "node:util";
import { Client, ClosedError, HTTPError, SDKError, TransportError } from "../index.mjs";
import { deferred, respond, server, TOKEN } from "./fixture.mjs";

const localClient = (endpoint) => new Client(endpoint, TOKEN, { allowHTTP: true });

test("single reads preserve exact values and encode each literal path segment once", async (t) => {
  const values = [" \nsecret\t ", "", "🙂 / + %", "{{untouched}}"];
  const fixture = await server(t, (_request, response, number) => {
    respond(response, JSON.stringify({ value: values[number - 1] }));
  });
  const client = localClient(fixture.endpoint);
  for (const value of values) {
    assert.equal(await client.read("vault/α", "exact %2F ?#", "custom/🙂"), value);
  }
  for (const request of fixture.requests) {
    assert.equal(
      request.path,
      "/v1/secrets/vault%2F%CE%B1/exact%20%252F%20%3F%23/custom%2F%F0%9F%99%82",
    );
    assert.equal(request.headers.authorization, `Bearer ${TOKEN}`);
  }
  assert.equal(new Set(fixture.requests.map((request) => request.socket)).size, values.length);
  client.close();
});

test("fields returns a complete null-prototype string map, including special own keys", async (t) => {
  const bodies = [
    '{"fields":{"password":" \\n","empty":"","__proto__":"safe","constructor":"own"}}',
    '{"fields":{}}',
  ];
  const fixture = await server(t, (_request, response, number) =>
    respond(response, bodies[number - 1]),
  );
  const client = localClient(fixture.endpoint);
  const fields = await client.fields("vault", "item");
  assert.equal(Object.getPrototypeOf(fields), null);
  assert.deepEqual(Object.keys(fields), ["password", "empty", "__proto__", "constructor"]);
  assert.equal(fields.password, " \n");
  assert.equal(fields.empty, "");
  assert.equal(Object.getOwnPropertyDescriptor(fields, "__proto__").value, "safe");
  assert.equal(fields.constructor, "own");
  const empty = await client.fields("vault", "item");
  assert.equal(Object.getPrototypeOf(empty), null);
  assert.equal(Object.keys(empty).length, 0);
  assert.equal(fixture.requests[0].path, "/v1/secrets/vault/item");
  client.close();
});

test("fresh reads preserve every non-200 status without retry, cache or error-body wait", {
  timeout: 5000,
}, async (t) => {
  const statuses = [201, 204, 400, 401, 403, 404, 429, 500, 503];
  let status = 200;
  let value = "first";
  const fixture = await server(t, (_request, response) => {
    if (status === 200) respond(response, JSON.stringify({ value }));
    else {
      response.writeHead(status, { "Content-Length": "999999999" });
      response.flushHeaders();
      // Error bodies deliberately never complete; the SDK must reject at headers.
    }
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 1000 });
  assert.equal(await client.read("vault", "item", "password"), "first");
  for (const code of statuses) {
    status = code;
    await assert.rejects(client.read("vault", "item", "password"), (error) => {
      assert.ok(error instanceof HTTPError);
      assert.equal(error.status, code);
      assert.equal(error.cause, undefined);
      return true;
    });
  }
  status = 200;
  value = "changed";
  assert.equal(await client.read("vault", "item", "password"), value);
  assert.equal(fixture.requests.length, statuses.length + 2);
  client.close();
});

test("concurrent calls are isolated; closing refuses new reads but admitted calls can finish", async (t) => {
  const received = deferred();
  const pending = [];
  const fixture = await server(t, (_request, response) => {
    pending.push(response);
    if (pending.length === 2) received.resolve();
  });
  const client = localClient(fixture.endpoint);
  const first = client.read("vault", "first", "password");
  const second = client.fields("vault", "second");
  await received.promise;
  client.close();
  client.close();
  await assert.rejects(client.read("vault", "new", "password"), ClosedError);
  await assert.rejects(client.fields("vault", "new"), ClosedError);
  respond(pending[1], '{"fields":{"password":"second"}}');
  respond(pending[0], '{"value":"first"}');
  assert.equal(await first, "first");
  assert.equal((await second).password, "second");
  assert.notEqual(fixture.requests[0].socket, fixture.requests[1].socket);
  assert.equal(fixture.requests.length, 2);
});

test("client formatting and public failures omit credentials, endpoint, references and raw causes", async (t) => {
  const marker = "private-reference-marker";
  const fixture = await server(t, (request) => request.socket.destroy());
  const client = localClient(fixture.endpoint);
  for (const text of [
    String(client),
    JSON.stringify(client),
    inspect(client),
    inspect(client, { showHidden: true, customInspect: false, depth: 20 }),
  ]) {
    assert.ok(!text.includes(TOKEN));
    assert.ok(!text.includes(fixture.endpoint));
  }
  await assert.rejects(client.read("vault", marker, "password"), (error) => {
    assert.ok(error instanceof SDKError);
    assert.ok(error instanceof TransportError);
    assert.equal(error.cause, undefined);
    for (const text of [String(error), JSON.stringify(error), inspect(error)]) {
      assert.ok(!text.includes(TOKEN));
      assert.ok(!text.includes(fixture.endpoint));
      assert.ok(!text.includes(marker));
    }
    return true;
  });
  assert.equal(fixture.requests.length, 1);
  client.close();
});
