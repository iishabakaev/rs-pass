import assert from "node:assert/strict";
import test from "node:test";
import { getCACertificates, setDefaultCACertificates } from "node:tls";
import { DirectClient, DirectError } from "../direct.mjs";
import { CA, respond, server } from "./fixture.mjs";

test("Node direct relay login requires hybrid HTTPS or explicit loopback HTTP", async (t) => {
  const previous = getCACertificates();
  setDefaultCACertificates([CA]);
  t.after(() => setDefaultCACertificates(previous));
  const vault = "00000000-0000-0000-0000-000000000001";
  for (const [tls, allowed] of [
    [{ certificate: "test-server.pem", ecdhCurve: "X25519MLKEM768" }, true],
    [{ certificate: "test-wrong-host.pem", ecdhCurve: "X25519MLKEM768" }, false],
    [{ certificate: "test-server.pem", ecdhCurve: "X25519" }, false],
    [undefined, true],
  ]) {
    const fixture = await server(t, (_request, response) => respond(response, "join"), tls);
    const client = new DirectClient("test-token", {
      MachineAccount: class {
        endpoint = () =>
          tls ? fixture.endpoint : fixture.endpoint.replace("127.0.0.1", "localhost");
        vault_ids = () => JSON.stringify([vault]);
        open = () => ({ free() {} });
        challenge = () => new Uint8Array([1]);
        proof = () => {
          throw new DirectError("test-stop");
        };
        free() {}
      },
    });
    await assert.rejects(client.read(vault, "item", "field"), {
      code: allowed ? "test-stop" : "transport",
    });
    client.close();
    assert.deepEqual(
      fixture.requests.map((request) => request.path),
      allowed ? [`/v1/vaults/${vault}/join`, `/v1/vaults/${vault}/challenge`] : [],
    );
  }
});
