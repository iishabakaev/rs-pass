// SPDX-License-Identifier: MPL-2.0

import * as http from "node:http";
import * as https from "node:https";
import { Readable } from "node:stream";
import { HYBRID_TLS } from "./configuration.mjs";
import { privateAgent } from "./transport.mjs";

// Node fetch has no per-request TLS group setting. Each dial owns its agent and TLS state.
export async function relayRequest(url, { method, signal, headers, body }) {
  const secure = url.protocol === "https:";
  const agent = privateAgent(url);
  const stream = await new Promise((resolve, reject) => {
    const request = (secure ? https : http).request(
      url,
      {
        agent,
        method,
        headers,
        signal,
        ...(secure && { ...HYBRID_TLS, rejectUnauthorized: true }),
      },
      resolve,
    );
    request.once("error", reject);
    request.once("close", () => agent.destroy());
    request.end(body);
  });
  return {
    status: stream.statusCode,
    ok: stream.statusCode >= 200 && stream.statusCode < 300,
    headers: new Headers(stream.headers),
    body: Readable.toWeb(stream),
  };
}
