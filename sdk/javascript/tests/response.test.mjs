import assert from "node:assert/strict";
import test from "node:test";
import { Client, ResponseError, ResponseTooLargeError, TransportError } from "../index.mjs";
import { MAX_RESPONSE, rawServer, respond, server, TOKEN } from "./fixture.mjs";

test("16 MiB encoded response limit is inclusive and enforced for declared and chunked bodies", async (t) => {
  const exact = `{"value":"${"s".repeat(MAX_RESPONSE - 12)}"}`;
  assert.equal(Buffer.byteLength(exact), MAX_RESPONSE);
  let mode = "exact";
  const fixture = await server(t, (_request, response) => {
    if (mode === "declared") {
      response.writeHead(200, { "Content-Length": String(MAX_RESPONSE + 1) });
      response.flushHeaders();
    } else {
      response.writeHead(200);
      const body = mode === "exact" ? exact : `${exact} `;
      for (let offset = 0; offset < body.length; offset += 65536) {
        response.write(body.slice(offset, offset + 65536));
      }
      response.end();
    }
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true, timeoutMs: 5000 });
  assert.equal((await client.read("v", "i", "f")).length, MAX_RESPONSE - 12);
  for (mode of ["declared", "chunked"]) {
    await assert.rejects(client.read("v", "i", "f"), ResponseTooLargeError);
  }
  assert.equal(fixture.requests.length, 3);
  client.close();
});

test("nonidentity encoding and malformed or truncated HTTP framing never return partial results", async (t) => {
  const fixture = await server(t, (_request, response) => {
    respond(response, '{"value":"looks-valid"}', 200, { "Content-Encoding": "gzip" });
  });
  const client = new Client(fixture.endpoint, TOKEN, { allowHTTP: true });
  await assert.rejects(client.read("v", "i", "f"), ResponseError);
  client.close();
  const replies = [
    'HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n{"value":"partial"}',
    'HTTP/1.1 200 OK\r\nContent-Length: 13\r\nContent-Length: 13\r\n\r\n{"value":"x"}',
    'HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n{"value":"x"}',
    "HTTP/1.1 200 OK\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nX\r\n{"value":"x"}\r\n0\r\n\r\n',
    'HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n{"value":"x"}',
  ];
  for (const reply of replies) {
    const raw = await rawServer(t, (socket) => socket.end(reply));
    const candidate = new Client(raw.endpoint, TOKEN, { allowHTTP: true });
    await assert.rejects(candidate.read("v", "i", "f"), (error) => {
      assert.ok(error instanceof TransportError || error instanceof ResponseError);
      assert.equal(error.cause, undefined);
      return true;
    });
    assert.equal(raw.requests.length, 1);
    candidate.close();
  }
});
