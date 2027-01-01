import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Client, ConfigurationError, TransportError } from "../index.mjs";
import { CA, respond, server, TOKEN } from "./fixture.mjs";

test("classical TLS cannot receive a client token even with a trusted certificate", async (t) => {
  const fixture = await server(t, (_request, response) => respond(response), {
    certificate: "test-server.pem",
    ecdhCurve: "X25519",
  });
  const client = new Client(fixture.endpoint, TOKEN, { ca: CA });
  await assert.rejects(client.read("v", "i", "f"), TransportError);
  client.close();
  assert.equal(fixture.requests.length, 0);
});

test("TLS verifies default trust and hostname; explicit PEM roots permit only the matching server", async (t) => {
  const fixture = await server(t, (_request, response) => respond(response), {
    certificate: "test-server.pem",
  });
  const defaultClient = new Client(fixture.endpoint, TOKEN);
  await assert.rejects(defaultClient.read("v", "i", "f"), TransportError);
  assert.equal(fixture.requests.length, 0);
  defaultClient.close();
  const trusted = new Client(fixture.endpoint, TOKEN, { ca: CA });
  assert.equal(await trusted.read("v", "i", "f"), "secret");
  trusted.close();
  const wrong = await server(t, (_request, response) => respond(response), {
    certificate: "test-wrong-host.pem",
  });
  const wrongClient = new Client(wrong.endpoint, TOKEN, { ca: CA });
  await assert.rejects(wrongClient.read("v", "i", "f"), TransportError);
  assert.equal(wrong.requests.length, 0);
  wrongClient.close();
  assert.throws(
    () => new Client(fixture.endpoint, TOKEN, { ca: `${CA}\ninvalid trailing PEM` }),
    ConfigurationError,
  );
});

test("client ignores global proxy/TLS agents and environment verification bypass", async (t) => {
  const target = await server(t, (_request, response) => respond(response));
  const proxy = await server(t, (_request, response) =>
    respond(response, '{"value":"wrong-proxy"}'),
  );
  const tlsFixture = await server(t, (_request, response) => respond(response), {
    certificate: "test-server.pem",
  });
  const previousHTTP = http.globalAgent;
  const previousHTTPS = https.globalAgent;
  const previousReject = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
  const previousProxy = process.env.HTTP_PROXY;
  const previousHTTPSProxy = process.env.HTTPS_PROXY;
  const previousUseProxy = process.env.NODE_USE_ENV_PROXY;
  const previousHome = process.env.HOME;
  const homeDirectory = mkdtempSync(join(tmpdir(), "rspass-sdk-netrc-"));
  writeFileSync(
    join(homeDirectory, ".netrc"),
    "machine 127.0.0.1 login forbidden-user password forbidden-password\n",
    { mode: 0o600 },
  );
  process.env.HOME = homeDirectory;
  http.globalAgent = new http.Agent({ proxyEnv: { HTTP_PROXY: proxy.endpoint } });
  https.globalAgent = new https.Agent({
    rejectUnauthorized: false,
    proxyEnv: { HTTPS_PROXY: proxy.endpoint },
  });
  process.env.HTTP_PROXY = proxy.endpoint;
  process.env.HTTPS_PROXY = proxy.endpoint;
  process.env.NODE_USE_ENV_PROXY = "1";
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
  t.after(() => {
    http.globalAgent.destroy();
    https.globalAgent.destroy();
    http.globalAgent = previousHTTP;
    https.globalAgent = previousHTTPS;
    for (const [name, value] of Object.entries({
      NODE_TLS_REJECT_UNAUTHORIZED: previousReject,
      HTTP_PROXY: previousProxy,
      HTTPS_PROXY: previousHTTPSProxy,
      NODE_USE_ENV_PROXY: previousUseProxy,
      HOME: previousHome,
    })) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    rmSync(homeDirectory, { recursive: true });
  });
  const plain = new Client(target.endpoint, TOKEN, { allowHTTP: true });
  assert.equal(await plain.read("v", "i", "f"), "secret");
  plain.close();
  const secure = new Client(tlsFixture.endpoint, TOKEN);
  await assert.rejects(secure.read("v", "i", "f"), TransportError);
  secure.close();
  assert.equal(proxy.requests.length, 0);
  assert.equal(target.requests.length, 1);
  assert.equal(target.requests[0].headers.authorization, `Bearer ${TOKEN}`);
  assert.equal(tlsFixture.requests.length, 0);
});
