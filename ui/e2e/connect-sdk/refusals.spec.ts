// SPDX-License-Identifier: MPL-2.0

import { gzipSync } from "node:zlib";
import { expect, MAX_RESPONSE, TOKEN, test } from "./fixture";

test("configuration, literal references and per-call options fail before secret I/O", async ({
  page,
  connect,
}) => {
  const result = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const configurations = [
        [location.origin, token, {}],
        [`${location.origin}/`, token, { allowHTTP: true }],
        [`${location.origin}?query`, token, { allowHTTP: true }],
        [`${location.origin}#fragment`, token, { allowHTTP: true }],
        ["https://example.invalid", token, { allowHTTP: true }],
        [location.origin.replace("//", "//user:password@"), token, { allowHTTP: true }],
        [location.origin, "short", { allowHTTP: true }],
        [location.origin, "rsst1-service-account", { allowHTTP: true }],
        [location.origin, `${token} `, { allowHTTP: true }],
        [location.origin, "x".repeat(65537), { allowHTTP: true }],
        [location.origin, token, { allowHTTP: true, ca: "private CA" }],
        [location.origin, token, { allowHTTP: true, fetch: () => undefined }],
        [location.origin, token, { allowHTTP: true, timeoutMs: 0 }],
        [location.origin, token, { allowHTTP: true, timeoutMs: 1.5 }],
        [location.origin, token, { allowHTTP: true, timeoutMs: 2147483648 }],
        [location.origin, token, null],
      ];
      const names = [];
      for (const args of configurations) {
        try {
          new Client(...args);
          names.push("unexpected success");
        } catch (error) {
          names.push((error as Error).name);
        }
      }
      const client = new Client(location.origin, token, { allowHTTP: true });
      for (const reference of ["", ".", "..", "line\nfeed", "\ud800", "é".repeat(2048)]) {
        try {
          await client.read(reference, "i", "f");
          names.push("unexpected success");
        } catch (error) {
          names.push((error as Error).name);
        }
      }
      for (const options of [
        null,
        [],
        { signal: {} },
        { signal: new AbortController().signal, extra: true },
      ]) {
        try {
          await client.read("v", "i", "f", options);
          names.push("unexpected success");
        } catch (error) {
          names.push((error as Error).name);
        }
      }
      const boundary = await client.read("é".repeat(2047), "i", "f");
      client.close();
      client.close();
      try {
        await client.read("v", "i", "f");
        names.push("unexpected success");
      } catch (error) {
        names.push((error as Error).name);
      }
      return { names, boundary };
    },
    { token: TOKEN },
  );
  expect(result.names).toEqual([
    ...Array.from({ length: 16 }, () => "ConfigurationError"),
    ...Array.from({ length: 6 }, () => "InvalidReferenceError"),
    ...Array.from({ length: 4 }, () => "ConfigurationError"),
    "ClosedError",
  ]);
  expect(result.boundary).toBe("fixture");
  expect(connect.requests).toHaveLength(1);
});

test("success bodies enforce UTF-8, exact grammar, unique decoded keys and identity encoding", async ({
  page,
  connect,
}) => {
  const cases = [
    { body: '{"value":"first","value":"second"}' },
    { body: '{"value":null}' },
    { body: '{"value":{"nested":"secret"}}' },
    { body: '{"value":"secret"} trailing' },
    { body: '\ufeff{"value":"secret"}' },
    { body: '{"value":"\\ud800"}' },
    {
      body: Buffer.from([
        0x7b, 0x22, 0x76, 0x61, 0x6c, 0x75, 0x65, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d,
      ]),
    },
    { body: '{"fields":{"a":"one","\\u0061":"two"}}', fields: true },
    { body: '{"fields":{"constructor":null}}', fields: true },
    { body: '{"fields":{"secret":{"nested":"value"}}}', fields: true },
    { body: '{"value":"secret"}', fields: true },
    { body: gzipSync('{"value":"secret"}'), encoding: "gzip" },
  ];
  connect.respond((request, response) => {
    const index = Number(request.url?.split("/").at(-1));
    const value = cases[index];
    if (value.encoding) response.setHeader("Content-Encoding", value.encoding);
    response.end(value.body);
  });
  const results = await page.evaluate(
    async ({ token, fields }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true });
      const results = [];
      try {
        for (const [index, complete] of fields.entries()) {
          try {
            if (complete) await client.fields("v", String(index));
            else await client.read("v", "i", String(index));
            results.push("unexpected success");
          } catch (caught) {
            const error = caught as Error & { cause?: unknown };
            results.push({ name: error.name, cause: error.cause, text: String(error) });
          }
        }
      } finally {
        client.close();
      }
      return results;
    },
    { token: TOKEN, fields: cases.map((value) => !!value.fields) },
  );
  expect(results).toHaveLength(cases.length);
  for (const result of results) {
    expect(result).toMatchObject({ name: "ResponseError", cause: undefined });
    expect(JSON.stringify(result)).not.toContain("secret");
  }
  expect(connect.requests).toHaveLength(cases.length);
});

test("stream size is bounded before decoding and truncated responses never return partial values", async ({
  page,
  connect,
}) => {
  const prefix = '{"value":"';
  const suffix = '"}';
  const exact = `${prefix}${"x".repeat(MAX_RESPONSE - prefix.length - suffix.length)}${suffix}`;
  connect.respond((request, response) => {
    const kind = request.url?.split("/").at(-1);
    if (kind === "exact") response.end(exact);
    else if (kind === "declared") {
      response.writeHead(200, { "Content-Length": MAX_RESPONSE + 1 });
      response.flushHeaders();
    } else if (kind === "chunked") {
      response.write(prefix);
      response.write("x".repeat(MAX_RESPONSE));
      response.end(suffix);
    } else {
      response.writeHead(200, { "Content-Length": 1000, Connection: "close" });
      response.end('{"value":"partial"}');
    }
  });
  const results = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true, timeoutMs: 2000 });
      const results = [];
      try {
        for (const kind of ["exact", "declared", "chunked", "truncated"]) {
          try {
            const value = await client.read("v", "i", kind);
            results.push({ length: value.length });
          } catch (caught) {
            const error = caught as Error & { cause?: unknown };
            results.push({ name: error.name, cause: error.cause });
          }
        }
      } finally {
        client.close();
      }
      return results;
    },
    { token: TOKEN },
  );
  expect(results[0]).toEqual({ length: MAX_RESPONSE - prefix.length - suffix.length });
  expect(results[1]).toEqual({ name: "ResponseTooLargeError", cause: undefined });
  expect(results[2]).toEqual({ name: "ResponseTooLargeError", cause: undefined });
  expect(results[3]).toEqual({ name: "TransportError", cause: undefined });
  expect(connect.requests).toHaveLength(4);
});
