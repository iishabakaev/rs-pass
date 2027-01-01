import { execFileSync } from "node:child_process";
import { expect, test } from "@playwright/test";
import { type Env, NATIVE_HOST, setUp, tearDown } from "./harness";

/**
 * Safari's path without Safari (it needs a signed or manually allowed extension): the app
 * extension starts `rs-pass-native-host --safari` once per message (docs/tech/browser-extension.md
 * § Safari); here the test plays the app extension.
 */
let env: Env | undefined;

test.beforeAll(async () => {
  env = await setUp();
});

test.afterAll(() => tearDown(env));

function send(message: object): Record<string, unknown> {
  const body = Buffer.from(JSON.stringify(message));
  const length = Buffer.alloc(4);
  length.writeUInt32LE(body.length);
  const out = execFileSync(NATIVE_HOST, ["--safari"], {
    input: Buffer.concat([length, body]),
    env: { ...process.env, RS_PASS_DATA_DIR: env?.data ?? "" },
    timeout: 30_000,
  });
  return JSON.parse(out.subarray(4, 4 + out.readUInt32LE(0)).toString());
}

test("safari host: one message per process, pairing token, then answers", () => {
  expect(send({ id: 1, method: "status" })).toMatchObject({ result: { paired: false } });
  expect(send({ id: 2, method: "search", params: { query: "E2E" } })).toMatchObject({
    error: { code: "not_paired" },
  });
  const paired = send({ id: 3, method: "pair", params: { code: "123456" } });
  const token = (paired.result as { token?: unknown }).token;
  expect(typeof token).toBe("string");
  const found = send({ id: 4, method: "search", params: { query: "E2E" }, token });
  expect(JSON.stringify(found)).toContain("E2E Login");
});
