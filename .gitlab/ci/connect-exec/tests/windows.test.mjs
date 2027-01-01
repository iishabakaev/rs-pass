// SPDX-License-Identifier: MPL-2.0

import assert from "node:assert/strict";
import test from "node:test";
import { childEnvironment, configuration } from "../configuration.mjs";
import { environment, respond, server } from "./fixture.mjs";

const executable = String.raw`C:\Program Files\Trusted\run.exe`;
const failure = { message: "rs-pass connect GitLab job failed" };

function windowsEnvironment(endpoint, overrides = {}) {
  return environment(endpoint, {
    RS_PASS_CONNECT_COMMAND: JSON.stringify([executable]),
    ...overrides,
  });
}

test("Windows rejects ambiguous bindings, GitLab reserved names and nonlocal commands before I/O", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const first = ["Password", "vault", "item", "password"];
  const cases = [
    ...[
      ["password", "vault", "item", "other"],
      ...["rs_pass_other", "RS_PASS_CONNECT_TOKEN", "cI_job_token", "INPUT_other", "GiTlAb_Ci"].map(
        (name) => [name, "vault", "item", "field"],
      ),
      ["OTHER", "vault", "..", "field"],
      ["OTHER", "vault", "item", "\ud800"],
      ["OTHER", "vault", "item", "x".repeat(4097)],
      ["OTHER", "vault", "item"],
    ].map((last) => ({ RS_PASS_CONNECT_BINDINGS: JSON.stringify([first, last]) })),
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
    ].map((path) => ({ RS_PASS_CONNECT_COMMAND: JSON.stringify([path]) })),
  ];
  for (const overrides of cases) {
    assert.throws(
      () => configuration(windowsEnvironment(fixture.endpoint, overrides), "win32", "24.22.0"),
      failure,
    );
  }
  assert.equal(fixture.requests.length, 0);
});

test("Windows preserves GitLab marker, debug and connect option refusals before I/O", {
  timeout: 10000,
}, async (t) => {
  const fixture = await server(t, (_request, response) => respond(response));
  const cases = [
    { GITLAB_CI: undefined },
    { GITLAB_CI: "false" },
    ...["CI_DEBUG_TRACE", "CI_DEBUG_SERVICES"].flatMap((name) =>
      ["true", "TRUE", "1", "False", " secret-debug-value "].map((value) => ({ [name]: value })),
    ),
    { RS_PASS_CONNECT_ALLOW_HTTP: "TRUE" },
    { RS_PASS_CONNECT_ALLOW_HTTP: "false" },
    { RS_PASS_CONNECT_REQUEST_TIMEOUT_MS: "2147483648" },
    { RS_PASS_CONNECT_COMMAND_TIMEOUT_MS: "0" },
    { RS_PASS_CONNECT_CA: "not a certificate" },
    { RS_PASS_CONNECT_TOKEN: "rsst1-not-a-client-token" },
    { RS_PASS_CONNECT_ENDPOINT: `${fixture.endpoint}/` },
  ];
  for (const overrides of cases) {
    assert.throws(
      () => configuration(windowsEnvironment(fixture.endpoint, overrides), "win32", "24.22.0"),
      failure,
    );
  }
  assert.equal(fixture.requests.length, 0);
  for (const value of [undefined, "", "false"]) {
    const configured = configuration(
      windowsEnvironment(fixture.endpoint, { CI_DEBUG_TRACE: value, CI_DEBUG_SERVICES: value }),
      "win32",
      "24.22.0",
    );
    configured.client.close();
  }
});

test("Windows accepts local-drive executables, literal arguments and unchanged reference segments", () => {
  const fields = [
    ["path", "vault/a", "item%2F", "custom!'()"],
    ["__proto__", "vault", "item", "password"],
    ["constructor", "vault", "item", "empty"],
  ];
  const args = ["", "space value", 'quote"value', "trailing\\", "$(literal)", "a;b", "line\nbreak"];
  for (const path of [executable, "d:/Program Files/Trusted/RUN.ExE"]) {
    const configured = configuration(
      windowsEnvironment("https://connect.example", {
        RS_PASS_CONNECT_BINDINGS: JSON.stringify(fields),
        RS_PASS_CONNECT_COMMAND: JSON.stringify([path, ...args]),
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

test("Windows replaces inherited spellings, scrubs private inputs and preserves GitLab facilities", () => {
  const inherited = JSON.parse(
    '{"Path":"mixed-old","PATH":"upper-old","path":"lower-old",' +
      '"__proto__":"prototype-old","constructor":"constructor-old",' +
      '"input_lower":"input-secret","INPUT_TOKEN":"token-secret",' +
      '"Rs_Pass_Service_Token":"service-secret","rs_pass_connect_token":"connect-secret",' +
      '"rS_pAsS_source_dir":"private-source","CI_JOB_TOKEN":"runner-token",' +
      '"Ci_Project_Dir":"runner-workspace","GITLAB_CI":"true","TEST_INHERITED":"kept"}',
  );
  const configured = configuration(
    windowsEnvironment("https://connect.example", {
      RS_PASS_CONNECT_BINDINGS: JSON.stringify(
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
      ["CI_JOB_TOKEN", "runner-token"],
      ["CI_PROJECT_DIR", "runner-workspace"],
      ["CONSTRUCTOR", "resolved-CONSTRUCTOR"],
      ["GITLAB_CI", "true"],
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

test("Unix keeps case-distinct bindings and special environment own keys independent", () => {
  const fields = [
    ["PASSWORD", "vault", "item", "first"],
    ["password", "vault", "item", "second"],
    ["__proto__", "vault", "item", "third"],
    ["constructor", "vault", "item", "fourth"],
  ];
  const configured = configuration(
    environment("https://connect.example", {
      RS_PASS_CONNECT_BINDINGS: JSON.stringify(fields),
      RS_PASS_CONNECT_COMMAND: JSON.stringify(["/usr/bin/trusted"]),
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
