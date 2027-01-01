// SPDX-License-Identifier: MPL-2.0

import { isAbsolute } from "node:path";
import { requestPath } from "../../../sdk/javascript/configuration.mjs";
import { Client } from "../../../sdk/javascript/index.mjs";

export class JobError extends Error {
  constructor() {
    super("rs-pass connect GitLab job failed");
  }
}

function json(input) {
  if (typeof input !== "string" || Buffer.byteLength(input, "utf8") > 256 * 1024) {
    throw new JobError();
  }
  return JSON.parse(input);
}

function milliseconds(input, fallback, maximum) {
  const value = input ?? fallback;
  if (!/^[1-9][0-9]*$/.test(value) || Number(value) > maximum) throw new JobError();
  return Number(value);
}

function bindings(input, platform) {
  const tuples = json(input);
  if (!Array.isArray(tuples) || tuples.length < 1 || tuples.length > 64) throw new JobError();
  const names = new Set();
  for (const tuple of tuples) {
    if (
      !Array.isArray(tuple) ||
      tuple.length !== 4 ||
      tuple.some((part) => typeof part !== "string")
    ) {
      throw new JobError();
    }
    const [name, ...segments] = tuple;
    const upper = name.toUpperCase();
    if (
      !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name) ||
      names.has(platform === "win32" ? upper : name) ||
      ["RS_PASS_", "CI_", "INPUT_"].some((prefix) => upper.startsWith(prefix)) ||
      upper === "GITLAB_CI"
    ) {
      throw new JobError();
    }
    names.add(platform === "win32" ? upper : name);
    if (platform === "win32") tuple[0] = upper;
    requestPath(segments);
  }
  return tuples;
}

function command(input, platform) {
  const args = json(input);
  if (
    !Array.isArray(args) ||
    args.length < 1 ||
    args.length > 128 ||
    args.some((part) => typeof part !== "string" || !part.isWellFormed() || part.includes("\0")) ||
    (platform === "win32" ? !/^[A-Za-z]:[\\/][^:]*\.exe$/i.test(args[0]) : !isAbsolute(args[0]))
  ) {
    throw new JobError();
  }
  return args;
}

export function configuration(env, platform = process.platform, version = process.versions.node) {
  try {
    const [major, minor] = version.split(".").map(Number);
    if (
      env.GITLAB_CI !== "true" ||
      !["linux", "darwin", "win32"].includes(platform) ||
      !Number.isInteger(major) ||
      !Number.isInteger(minor) ||
      major < 24 ||
      (major === 24 && minor < 22) ||
      [env.CI_DEBUG_TRACE, env.CI_DEBUG_SERVICES].some(
        (value) => value !== undefined && value !== "" && value !== "false",
      )
    ) {
      throw new JobError();
    }
    const fields = bindings(env.RS_PASS_CONNECT_BINDINGS, platform);
    const args = command(env.RS_PASS_CONNECT_COMMAND, platform);
    const allowHTTP = env.RS_PASS_CONNECT_ALLOW_HTTP ?? "false";
    if (!["true", "false"].includes(allowHTTP)) throw new JobError();
    const ca = env.RS_PASS_CONNECT_CA || undefined;
    if (ca && Buffer.byteLength(ca, "utf8") > 1024 * 1024) throw new JobError();
    const timeoutMs = milliseconds(env.RS_PASS_CONNECT_REQUEST_TIMEOUT_MS, "30000", 2147483647);
    const commandTimeoutMs = milliseconds(
      env.RS_PASS_CONNECT_COMMAND_TIMEOUT_MS,
      "900000",
      86400000,
    );
    const client = new Client(env.RS_PASS_CONNECT_ENDPOINT, env.RS_PASS_CONNECT_TOKEN, {
      timeoutMs,
      allowHTTP: allowHTTP === "true",
      ca,
    });
    return { client, fields, args, commandTimeoutMs };
  } catch {
    throw new JobError();
  }
}

export function childEnvironment(env, platform = process.platform) {
  const result = Object.create(null);
  for (const key of Object.keys(env).sort()) {
    const upper = key.toUpperCase();
    if (!upper.startsWith("RS_PASS_") && !upper.startsWith("INPUT_")) {
      const name = platform === "win32" ? upper : key;
      if (!Object.hasOwn(result, name)) result[name] = env[key];
    }
  }
  return result;
}
