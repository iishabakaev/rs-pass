// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { childEnvironment, configuration } from "../configuration.mjs";
import { environment, respond, server } from "./fixture.mjs";

const executable = String.raw`C:\Program Files\Trusted\run.exe`;
const failure = { message: "rs-pass connect action failed" };

function windowsEnvironment(endpoint, overrides = {}) {
  return environment(endpoint, { INPUT_COMMAND: JSON.stringify([executable]), ...overrides });
}

test("Windows rejects ambiguous bindings, late references and nonlocal executables before I/O", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const first = ["Password", "vault", "item", "password"];
  const cases = [
    ...[
      ["password", "vault", "item", "other"],
      ["INPUT_other", "vault", "item", "field"],
      ["rs_pass_service_token", "vault", "item", "field"],
      ["Rs_Pass_Connect_Token", "vault", "item", "field"],
      ["OTHER", "vault", "..", "field"],
      ["OTHER", "vault", "item", "\ud800"],
      ["OTHER", "vault", "item", "x".repeat(4097)],
      ["OTHER", "vault", "item"],
    ].map((last) => ({ INPUT_BINDINGS: JSON.stringify([first, last]) })),
    ...[
      "run.exe",
      "C:run.exe",
      String.raw`\run.exe`,
      "/run.exe",
      String.raw`\\server\share\run.exe`,
      String.raw`\\?\C:\run.exe`,
      String.raw`\\.\C:\run.exe`,
      String.raw`C:\run`,
      String.raw`C:\run.cmd`,
      String.raw`C:\run.bat`,
      String.raw`C:\run.exe:stream.exe`,
      String.raw`C:\folder:stream\run.exe`,
      "C:\\run.exe ",
    ].map((path) => ({ INPUT_COMMAND: JSON.stringify([path]) })),
  ];
  for (const overrides of cases) {
    assert.throws(
      () => configuration(windowsEnvironment(fixture.endpoint, overrides), "win32", "24.22.0"),
      failure,
    );
  }
  assert.equal(fixture.requests.length, 0);
});

test("Windows accepts explicit local executables and canonicalizes only binding names", () => {
  const fields = [
    ["path", "vault/a", "item%2F", "custom!'()"],
    ["__proto__", "vault", "item", "password"],
    ["constructor", "vault", "item", "empty"],
  ];
  const args = ["", "space value", 'quote"value', "trailing\\", "$(literal)", "a;b"];
  for (const path of [executable, "d:/Program Files/Trusted/RUN.ExE"]) {
    const configured = configuration(
      windowsEnvironment("https://connect.example", {
        INPUT_BINDINGS: JSON.stringify(fields),
        INPUT_COMMAND: JSON.stringify([path, ...args]),
      }),
      "win32",
      "24.22.0",
    );
    try {
      assert.deepEqual(configured.args, [path, ...args]);
      assert.deepEqual(
        configured.fields,
        fields.map(([name, ...segments]) => [name.toUpperCase(), ...segments]),
      );
    } finally {
      configured.client.close();
    }
  }
});

test("Windows environment replacement has one key per name, including special own properties", () => {
  const inherited = JSON.parse(
    '{"Path":"mixed-old","PATH":"upper-old","path":"lower-old",' +
      '"__proto__":"prototype-old","constructor":"constructor-old",' +
      '"input_lower":"input-secret","INPUT_TOKEN":"token-secret",' +
      '"Rs_Pass_Service_Token":"service-secret","rs_pass_connect_token":"connect-secret",' +
      '"TEST_INHERITED":"kept"}',
  );
  const configured = configuration(
    windowsEnvironment("https://connect.example", {
      INPUT_BINDINGS: JSON.stringify(
        ["path", "__proto__", "constructor"].map((name) => [name, "vault", "item", "field"]),
      ),
    }),
    "win32",
    "24.22.0",
  );
  try {
    const child = childEnvironment(inherited, "win32");
    assert.equal(Object.getPrototypeOf(child), null);
    assert.equal(child.PATH, "upper-old");
    for (const [name] of configured.fields) child[name] = `resolved-${name}`;
    assert.deepEqual(Object.entries(child).sort(), [
      ["CONSTRUCTOR", "resolved-CONSTRUCTOR"],
      ["PATH", "resolved-PATH"],
      ["TEST_INHERITED", "kept"],
      ["__PROTO__", "resolved-__PROTO__"],
    ]);
    assert.equal(Object.getPrototypeOf(child), null);
    assert.equal(inherited.Path, "mixed-old");
    assert.equal(Object.getOwnPropertyDescriptor(inherited, "__proto__").value, "prototype-old");
  } finally {
    configured.client.close();
  }
});

test("Unix keeps case-distinct bindings and special environment names independent", () => {
  const fields = [
    ["PASSWORD", "vault", "item", "first"],
    ["password", "vault", "item", "second"],
    ["__proto__", "vault", "item", "third"],
    ["constructor", "vault", "item", "fourth"],
  ];
  const configured = configuration(
    environment("https://connect.example", {
      INPUT_BINDINGS: JSON.stringify(fields),
      INPUT_COMMAND: JSON.stringify(["/usr/bin/trusted"]),
    }),
    "linux",
    "24.22.0",
  );
  try {
    assert.deepEqual(configured.fields, fields);
    const child = childEnvironment(
      JSON.parse('{"PASSWORD":"old-upper","password":"old-lower","__proto__":"old"}'),
      "linux",
    );
    for (const [name] of configured.fields) child[name] = `resolved-${name}`;
    assert.equal(Object.getPrototypeOf(child), null);
    assert.equal(child.PASSWORD, "resolved-PASSWORD");
    assert.equal(child.password, "resolved-password");
    assert.equal(Object.getOwnPropertyDescriptor(child, "__proto__").value, "resolved-__proto__");
    assert.equal(child.constructor, "resolved-constructor");
  } finally {
    configured.client.close();
  }
});
