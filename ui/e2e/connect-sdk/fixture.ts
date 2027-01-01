// SPDX-License-Identifier: MPL-2.0

import { once } from "node:events";
import { readFile } from "node:fs/promises";
import {
  createServer,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { test as base, expect } from "@playwright/test";

export const TOKEN = "browser-fixture-token-only";
export const MAX_RESPONSE = 16 * 1024 * 1024;
type Handler = (request: IncomingMessage, response: ServerResponse) => void;
type RequestRecord = { path: string; headers: IncomingHttpHeaders };
type ConnectFixture = {
  origin: string;
  requests: RequestRecord[];
  respond: (handler: Handler) => void;
};

export async function listener(handler: Handler) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("missing fixture address");
  return {
    origin: `http://127.0.0.1:${address.port}`,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      );
    },
  };
}

export const test = base.extend<{ connect: ConnectFixture }>({
  connect: async ({ page }, use) => {
    const requests: RequestRecord[] = [];
    let handler: Handler = (_request, response) => response.end('{"value":"fixture"}');
    const server = await listener((request, response) => {
      const path = request.url ?? "/";
      if (path.startsWith("/v1/secrets/")) {
        requests.push({ path, headers: { ...request.headers } });
        handler(request, response);
      } else if (/^\/sdk\/javascript\/[a-z-]+\.mjs$/.test(path)) {
        const name = path.slice("/sdk/javascript/".length);
        readFile(new URL(`../../../sdk/javascript/${name}`, import.meta.url))
          .then((body) =>
            response
              .writeHead(200, {
                "Content-Type": "text/javascript",
                "Access-Control-Allow-Origin": "*",
              })
              .end(body),
          )
          .catch(() => response.writeHead(404).end());
      } else {
        response
          .writeHead(200, { "Content-Type": "text/html" })
          .end("<!doctype html><title>Connect SDK fixture</title>");
      }
    });
    try {
      await page.goto(`${server.origin}/page?private-referrer`);
      await use({
        origin: server.origin,
        requests,
        respond: (next) => {
          handler = next;
        },
      });
    } finally {
      await server.close();
    }
  },
});

export { expect };
