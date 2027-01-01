// SPDX-License-Identifier: MPL-2.0

import { addAbortListener } from "node:events";
import * as http from "node:http";
import * as https from "node:https";
import {
  CancelledError,
  HTTPError,
  ResponseError,
  ResponseTooLargeError,
  TimeoutError,
  TransportError,
} from "./errors.mjs";
import { decodeResponse, MAX_RESPONSE, responseLength } from "./response.mjs";

// Do not delegate a loopback exception to the system resolver.
function loopbackLookup(_host, { all, family }, callback) {
  const v4 = { address: "127.0.0.1", family: 4 };
  const v6 = { address: "::1", family: 6 };
  const first = family === 6 ? v6 : v4;
  queueMicrotask(() => {
    if (all) callback(null, [v4, v6]);
    else callback(null, first.address, first.family);
  });
}

export function privateAgent({ protocol, hostname }) {
  const options = { keepAlive: false, proxyEnv: {} };
  if (hostname === "localhost") options.lookup = loopbackLookup;
  return protocol === "https:"
    ? new https.Agent({ ...options, maxCachedSessions: 0 })
    : new http.Agent(options);
}

export function request(configuration, token, path, property, signal) {
  return new Promise((resolve, reject) => {
    let outgoing;
    let incoming;
    let agent;
    let timer;
    let subscription;
    let settled = false;
    const chunks = [];
    let size = 0;
    const finish = (error, result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      subscription?.[Symbol.dispose]();
      incoming?.destroy();
      outgoing?.destroy();
      if (!outgoing) agent?.destroy();
      chunks.length = 0;
      if (error) reject(error);
      else resolve(result);
    };
    if (signal?.aborted) {
      finish(new CancelledError());
      return;
    }
    try {
      timer = setTimeout(() => finish(new TimeoutError()), configuration.timeoutMs);
      const secure = configuration.protocol === "https:";
      agent = privateAgent(configuration);
      outgoing = (secure ? https : http).request({
        ...configuration,
        path,
        method: "GET",
        agent,
        rejectUnauthorized: true,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          "Accept-Encoding": "identity",
          Connection: "close",
        },
      });
      outgoing.once("close", () => agent.destroy());
      outgoing.on("error", () => finish(new TransportError()));
      outgoing.on("upgrade", (_response, socket) => {
        socket.destroy();
        finish(new HTTPError(101));
      });
      outgoing.once("response", (response) => {
        incoming = response;
        incoming.on("error", () => finish(new TransportError()));
        incoming.once("close", () => {
          if (!settled) finish(new TransportError());
        });
        if (response.statusCode !== 200) {
          finish(new HTTPError(response.statusCode));
          return;
        }
        let length;
        try {
          length = responseLength(response);
        } catch (error) {
          finish(error);
          return;
        }
        response.on("data", (chunk) => {
          if (settled) return;
          size += chunk.length;
          if (size > MAX_RESPONSE) finish(new ResponseTooLargeError());
          else chunks.push(chunk);
        });
        response.once("end", () => {
          if (!response.complete || (length !== undefined && length !== size)) {
            finish(new ResponseError());
            return;
          }
          try {
            finish(undefined, decodeResponse(Buffer.concat(chunks, size), property));
          } catch (error) {
            finish(error);
          }
        });
      });
      if (signal) subscription = addAbortListener(signal, () => finish(new CancelledError()));
      outgoing.end();
    } catch {
      finish(new TransportError());
    }
  });
}
