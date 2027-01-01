import assert from "node:assert/strict";
import test from "node:test";
import { Client, ConfigurationError, InvalidReferenceError, ResponseError } from "../index.mjs";
import { respond, server, TOKEN } from "./fixture.mjs";

test("invalid endpoint, token and options are refused before credentials can be sent", () => {
  const endpoints = [
    "http://localhost",
    "https://host/",
    "https://host/path",
    "https://user@host",
    "https://host?",
    "https://host#",
    "https://host?query",
    "https://host#fragment",
    "https://host\\path",
    "https://host\n",
    " https://host",
    "https://host:0",
    "https://host:",
    "https://host:65536",
    "ftp://host",
    "https://",
    "https://[v1.host]",
    "https://host/%2e",
    "https://host\u007f",
    "https://\ud800",
    null,
    42,
  ];
  for (const endpoint of endpoints) {
    assert.throws(() => new Client(endpoint, TOKEN), ConfigurationError);
  }
  for (const token of [
    "short",
    "rsst1-service-account-secret",
    " ".repeat(16),
    "a".repeat(65537),
    `a${"b".repeat(15)}\n`,
    "é".repeat(16),
    null,
    42,
  ]) {
    assert.throws(() => new Client("https://localhost", token), ConfigurationError);
  }
  for (const timeoutMs of [0, -1, 0.5, Infinity, NaN, 2147483648, "30", true, null]) {
    assert.throws(() => new Client("https://localhost", TOKEN, { timeoutMs }), ConfigurationError);
  }
  for (const allowHTTP of ["true", 1, null]) {
    assert.throws(() => new Client("https://localhost", TOKEN, { allowHTTP }), ConfigurationError);
  }
  for (const ca of ["", "not-a-certificate", Buffer.from("bad"), [], null]) {
    assert.throws(() => new Client("https://localhost", TOKEN, { ca }), ConfigurationError);
  }
});

test("references and per-call signal validate before I/O; token and UTF-8 boundaries are exact", async (t) => {
  const fixture = await server(t, (_request, response) => respond(response), {
    maxHeaderSize: 70000,
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true });
  const invalid = [
    "",
    ".",
    "..",
    "nul\0",
    "control\u0085",
    "\ud800",
    "\udc00",
    42,
    null,
    "a".repeat(4096),
  ];
  for (const reference of invalid) {
    await assert.rejects(client.read("v", "i", reference), InvalidReferenceError);
    await assert.rejects(client.fields("v", reference), InvalidReferenceError);
  }
  for (const signal of [null, {}, { aborted: false }, 1, "signal"]) {
    await assert.rejects(client.read("v", "i", "f", { signal }), ConfigurationError);
  }
  assert.equal(fixture.requests.length, 0);
  assert.equal(await client.read("v", "i", "é".repeat(2047)), "secret");
  assert.equal(Buffer.byteLength(`vi${"é".repeat(2047)}`), 4096);
  await assert.rejects(client.read("v", "i", `${"é".repeat(2047)}x`), InvalidReferenceError);
  assert.equal(fixture.requests.length, 1);
  client.close();
  for (const length of [16, 65536]) {
    const token = "a".repeat(length);
    const boundary = new Client(fixture.endpoint, token, { allowHTTP: true });
    assert.equal(await boundary.read("v", "i", "f"), "secret");
    assert.equal(fixture.requests.at(-1).headers.authorization, `Bearer ${token}`);
    boundary.close();
  }
});

test("strict UTF-8/JSON rejects duplicate keys, wrong shapes, nesting, trailing data and scalar faults", async (t) => {
  let body;
  const fixture = await server(t, (_request, response) => respond(response, body));
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true });
  const invalid = [
    "",
    "[]",
    "null",
    '{"value":null}',
    '{"value":1}',
    '{"value":true}',
    '{"value":[]}',
    '{"value":{}}',
    '{"value":"first","value":"last"}',
    '{"value":"first","val\\u0075e":"last"}',
    '{"value":"x","extra":"y"}',
    '{"Value":"x"}',
    '{"value":"x"} {}',
    '{"value":"x",}',
    '{"value":"\\ud800"}',
    '{"value":"\\udc00"}',
    '{"value":"\\ud800a"}',
    '{"value":"line\nraw"}',
    '\ufeff{"value":"x"}',
    '{"value":NaN}',
    '{"value":Infinity}',
    Buffer.from([
      0x7b, 0x22, 0x76, 0x61, 0x6c, 0x75, 0x65, 0x22, 0x3a, 0x22, 0xc0, 0xaf, 0x22, 0x7d,
    ]),
    `{"value":${"[".repeat(20000)}0${"]".repeat(20000)}}`,
  ];
  for (body of invalid) {
    await assert.rejects(client.read("v", "i", "f"), (error) => {
      assert.ok(error instanceof ResponseError);
      assert.equal(error.cause, undefined);
      return true;
    });
  }
  const invalidMaps = [
    '{"fields":null}',
    '{"fields":[]}',
    '{"fields":{"x":null}}',
    '{"fields":{"x":true}}',
    '{"fields":{"x":1}}',
    '{"fields":{"x":{}}}',
    '{"fields":{"x":[]}}',
    '{"fields":{"x":"first","x":"last"}}',
    '{"fields":{"x":"first","\\u0078":"last"}}',
    '{"fields":{"\\ud800":"x"}}',
    '{"fields":{"x":"\\udc00"}}',
    '{"fields":{},"fields":{}}',
    '{"fields":{},"value":"x"}',
    '{"value":"x"}',
    '{"fields":{"x":"ok"},}',
  ];
  for (body of invalidMaps) await assert.rejects(client.fields("v", "i"), ResponseError);
  body = ' \r\n\t{"value":"\\ud83d\\ude42\\/\\\\\\"\\b\\f\\n\\r\\t\\u0000"}\t\r\n ';
  assert.equal(await client.read("v", "i", "f"), '🙂/\\"\b\f\n\r\t\0');
  client.close();
});
