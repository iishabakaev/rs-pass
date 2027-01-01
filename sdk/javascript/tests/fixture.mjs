import { readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";

export const TOKEN = "test-connect-client-token-only";
export const MAX_RESPONSE = 16 * 1024 * 1024;
// The shared fixture private key is exclusively a test credential.
const fixtures = new URL("../../python/tests/fixtures/", import.meta.url);
export const CA = readFileSync(new URL("test-ca.pem", fixtures), "utf8");
const key = readFileSync(new URL("test-only-key.pem", fixtures));

export function deferred() {
  return Promise.withResolvers();
}

export async function server(t, callback, { certificate, maxHeaderSize, ecdhCurve } = {}) {
  const requests = [];
  const handler = (request, response) => {
    requests.push({ path: request.url, headers: request.headers, socket: request.socket });
    callback(request, response, requests.length);
  };
  const options = { maxHeaderSize };
  const instance = certificate
    ? https.createServer(
        { ...options, ecdhCurve, key, cert: readFileSync(new URL(certificate, fixtures)) },
        handler,
      )
    : http.createServer(options, handler);
  instance.on("clientError", (_error, socket) => socket.destroy());
  await new Promise((resolve) => instance.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    instance.closeAllConnections();
    await new Promise((resolve) => instance.close(resolve));
  });
  return {
    endpoint: `${certificate ? "https" : "http"}://127.0.0.1:${instance.address().port}`,
    requests,
    instance,
  };
}

export function respond(response, body = '{"value":"secret"}', status = 200, headers = {}) {
  response.writeHead(status, { "Content-Type": "application/json", ...headers });
  response.end(body);
}

export async function rawServer(t, reply) {
  const requests = [];
  const instance = net.createServer((socket) => {
    socket.on("error", () => {});
    let input = "";
    socket.on("data", (chunk) => {
      input += chunk.toString("latin1");
      if (!input.includes("\r\n\r\n")) return;
      requests.push(input);
      socket.removeAllListeners("data");
      reply(socket, requests.length);
    });
  });
  const sockets = new Set();
  instance.on("connection", (socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise((resolve) => instance.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => instance.close(resolve));
  });
  return { endpoint: `http://127.0.0.1:${instance.address().port}`, requests };
}
