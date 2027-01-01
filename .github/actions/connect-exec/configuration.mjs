// SPDX-License-Identifier: MPL-2.0

import { isAbsolute } from "node:path";
import { requestPath } from "../../../sdk/javascript/configuration.mjs";
import { Client } from "../../../sdk/javascript/index.mjs";

export class ActionError extends Error {
  constructor() {
    super("rs-pass connect action failed");
  }
}

function json(input) {
  if (typeof input !== "string" || Buffer.byteLength(input, "utf8") > 256 * 1024) {
    throw new ActionError();
  }
  return JSON.parse(input);
}

function milliseconds(input, fallback, maximum) {
  const value = input ?? fallback;
  if (!/^[1-9][0-9]*$/.test(value) || Number(value) > maximum) throw new ActionError();
  return Number(value);
}

function bindings(input, platform) {
  const tuples = json(input);
  if (!Array.isArray(tuples) || tuples.length < 1 || tuples.length > 64) throw new ActionError();
  const names = new Set();
  for (const tuple of tuples) {
    if (
      !Array.isArray(tuple) ||
      tuple.length !== 4 ||
      tuple.some((part) => typeof part !== "string")
    ) {
      throw new ActionError();
    }
    const [name, ...segments] = tuple;
    const reserved = name.toUpperCase();
    if (
      !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(name) ||
      names.has(platform === "win32" ? reserved : name) ||
      reserved.startsWith("INPUT_") ||
      ["RS_PASS_SERVICE_TOKEN", "RS_PASS_CONNECT_TOKEN"].includes(reserved)
    ) {
      throw new ActionError();
    }
    names.add(platform === "win32" ? reserved : name);
    if (platform === "win32") tuple[0] = reserved;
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
    throw new ActionError();
  }
  return args;
}

export function configuration(env, platform = process.platform, version = process.versions.node) {
  try {
    const [major, minor] = version.split(".").map(Number);
    if (
      env.GITHUB_ACTIONS !== "true" ||
      !["linux", "darwin", "win32"].includes(platform) ||
      major < 24 ||
      (major === 24 && minor < 22)
    ) {
      throw new ActionError();
    }
    const fields = bindings(env.INPUT_BINDINGS, platform);
    const args = command(env.INPUT_COMMAND, platform);
    const allowHTTP = env["INPUT_ALLOW-HTTP"] ?? "false";
    if (!["true", "false"].includes(allowHTTP)) throw new ActionError();
    const ca = env.INPUT_CA || undefined;
    if (ca && Buffer.byteLength(ca, "utf8") > 1024 * 1024) throw new ActionError();
    const timeoutMs = milliseconds(env["INPUT_REQUEST-TIMEOUT-MS"], "30000", 2147483647);
    const commandTimeoutMs = milliseconds(env["INPUT_COMMAND-TIMEOUT-MS"], "900000", 86400000);
    const client = new Client(env.INPUT_ENDPOINT, env.INPUT_TOKEN, {
      timeoutMs,
      allowHTTP: allowHTTP === "true",
      ca,
    });
    return { client, fields, args, commandTimeoutMs };
  } catch {
    throw new ActionError();
  }
}

export function childEnvironment(env, platform = process.platform) {
  const result = Object.create(null);
  for (const key of Object.keys(env).sort()) {
    const upper = key.toUpperCase();
    if (
      !upper.startsWith("INPUT_") &&
      !["RS_PASS_SERVICE_TOKEN", "RS_PASS_CONNECT_TOKEN"].includes(upper)
    ) {
      const name = platform === "win32" ? upper : key;
      if (!Object.hasOwn(result, name)) result[name] = env[key];
    }
  }
  return result;
}
