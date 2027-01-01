// SPDX-License-Identifier: MPL-2.0

import { expect, listener, TOKEN, test } from "./fixture";

test("literal reads preserve exact values, maps and fresh responses without cookies or referrers", async ({
  page,
  connect,
}) => {
  await page
    .context()
    .addCookies([{ name: "ambient", value: "must-not-send", url: connect.origin }]);
  connect.respond((request, response) => {
    response.setHeader("Cache-Control", "public, max-age=86400");
    if (request.url?.endsWith("/fields")) {
      response.end(
        '{"fields":{"__proto__":"plain","constructor":"own","empty":"","space":" \\t\\n "}}',
      );
    } else {
      response.end(JSON.stringify({ value: ` exact\tvalue\n${connect.requests.length} ` }));
    }
  });
  const result = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true });
      try {
        const first = await client.read("vault /%", "café !'()*", "pass/word%2F");
        const second = await client.read("vault /%", "café !'()*", "pass/word%2F");
        const fields = await client.fields("vault", "fields");
        return {
          first,
          second,
          entries: Object.entries(fields),
          nullPrototype: Object.getPrototypeOf(fields) === null,
          own: Object.hasOwn(fields, "__proto__"),
          clientText: String(client),
          clientJSON: JSON.stringify(client),
        };
      } finally {
        client.close();
      }
    },
    { token: TOKEN },
  );
  expect(result.first).toBe(" exact\tvalue\n1 ");
  expect(result.second).toBe(" exact\tvalue\n2 ");
  expect(result.entries).toEqual([
    ["__proto__", "plain"],
    ["constructor", "own"],
    ["empty", ""],
    ["space", " \t\n "],
  ]);
  expect(result.nullPrototype).toBe(true);
  expect(result.own).toBe(true);
  expect(result.clientText).not.toContain(TOKEN);
  expect(result.clientJSON).not.toContain(TOKEN);
  expect(result.clientText).not.toContain(connect.origin);
  expect(connect.requests).toHaveLength(3);
  expect(connect.requests[0].path).toBe(
    "/v1/secrets/vault%20%2F%25/caf%C3%A9%20%21%27%28%29%2A/pass%2Fword%252F",
  );
  for (const request of connect.requests) {
    expect(request.headers.authorization).toBe(`Bearer ${TOKEN}`);
    expect(request.headers.cookie).toBeUndefined();
    expect(request.headers.referer).toBeUndefined();
  }
});

test("exposed non-200 statuses fail before stalled error bodies and discard response data", async ({
  page,
  connect,
}) => {
  connect.respond((request, response) => {
    const status = Number(request.url?.split("/").at(-1));
    response.writeHead(status, { "Content-Type": "application/json" });
    response.flushHeaders();
    if (status === 204) response.end();
    else response.write('{"private":"error-body-secret');
  });
  const results = await page.evaluate(
    async ({ token }) => {
      const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
      const client = new Client(location.origin, token, { allowHTTP: true, timeoutMs: 1000 });
      const results = [];
      try {
        for (const status of [201, 204, 400, 401, 403, 404, 429, 500, 503]) {
          try {
            await client.read("vault", "item", String(status));
            results.push({ name: "unexpected success", status });
          } catch (caught) {
            const error = caught as Error & { status?: number; cause?: unknown };
            results.push({
              name: error.name,
              status: error.status,
              message: error.message,
              cause: error.cause,
              text: String(error),
            });
          }
        }
      } finally {
        client.close();
      }
      return results;
    },
    { token: TOKEN },
  );
  expect(results.map(({ name, status }) => ({ name, status }))).toEqual(
    [201, 204, 400, 401, 403, 404, 429, 500, 503].map((status) => ({ name: "HTTPError", status })),
  );
  for (const result of results) {
    expect(result).toMatchObject({ cause: undefined });
    expect(JSON.stringify(result)).not.toContain("error-body-secret");
    expect(JSON.stringify(result)).not.toContain(TOKEN);
    expect(JSON.stringify(result)).not.toContain(connect.origin);
  }
  expect(connect.requests).toHaveLength(9);
});

test("all same-origin and foreign-origin redirects refuse forwarding bearer credentials", async ({
  page,
  connect,
}) => {
  const forwarded: string[] = [];
  const foreign = await listener((request, response) => {
    forwarded.push(request.headers.authorization ?? "missing");
    response.end('{"value":"must-not-follow"}');
  });
  connect.respond((request, response) => {
    const parts = request.url?.split("/") ?? [];
    if (parts.at(-1) === "destination") {
      forwarded.push(request.headers.authorization ?? "missing");
      response.end('{"value":"must-not-follow"}');
      return;
    }
    const status = Number(parts.at(-1));
    const destination = parts.at(-2) === "foreign" ? foreign.origin : connect.origin;
    response
      .writeHead(status, { Location: `${destination}/v1/secrets/vault/item/destination` })
      .end();
  });
  try {
    const results = await page.evaluate(
      async ({ token }) => {
        const { Client } = await import(`${location.origin}/sdk/javascript/browser.mjs`);
        const client = new Client(location.origin, token, { allowHTTP: true });
        const results = [];
        try {
          for (const destination of ["same", "foreign"]) {
            for (const status of [301, 302, 303, 307, 308]) {
              try {
                await client.read("vault", destination, String(status));
                results.push("unexpected success");
              } catch (caught) {
                const error = caught as Error & { status?: number; cause?: unknown };
                results.push({ name: error.name, status: error.status, cause: error.cause });
              }
            }
          }
        } finally {
          client.close();
        }
        return results;
      },
      { token: TOKEN },
    );
    expect(results).toEqual(
      Array.from({ length: 10 }, () => ({
        name: "TransportError",
        status: undefined,
        cause: undefined,
      })),
    );
    expect(connect.requests).toHaveLength(10);
    expect(forwarded).toEqual([]);
  } finally {
    await foreign.close();
  }
});
