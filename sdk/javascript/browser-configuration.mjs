// SPDX-License-Identifier: MPL-2.0

import { ConfigurationError, InvalidReferenceError } from "./errors.mjs";

export function configuration(endpoint, token, options) {
  try {
    if (
      globalThis.window !== globalThis ||
      typeof globalThis.fetch !== "function" ||
      typeof AbortSignal.any !== "function" ||
      !options ||
      typeof options !== "object" ||
      Array.isArray(options) ||
      Object.keys(options).some((key) => !["timeoutMs", "allowHTTP"].includes(key))
    ) {
      throw new ConfigurationError();
    }
    const { timeoutMs = 30000, allowHTTP = false } = options;
    if (
      typeof allowHTTP !== "boolean" ||
      !Number.isInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > 2147483647 ||
      typeof token !== "string" ||
      token.length < 16 ||
      token.length > 65536 ||
      !/^[!-~]+$/.test(token) ||
      token.startsWith("rsst1-")
    ) {
      throw new ConfigurationError();
    }
    if (typeof endpoint !== "string" || !endpoint.isWellFormed() || /[\s\p{Cc}]/u.test(endpoint)) {
      throw new ConfigurationError();
    }
    const authority = endpoint.match(/^(https?):\/\/([^/?#@%\\]+)$/);
    if (!authority || authority[2].endsWith(":") || (authority[1] === "http" && !allowHTTP)) {
      throw new ConfigurationError();
    }
    const url = new URL(endpoint);
    // Location describes the URL; Window.origin also reflects sandboxed opaque origins.
    if (!url.hostname || url.port === "0" || url.origin !== globalThis.origin) {
      throw new ConfigurationError();
    }
    return { origin: url.origin, timeoutMs, fetch: globalThis.fetch.bind(globalThis) };
  } catch {
    throw new ConfigurationError();
  }
}

export function requestPath(segments) {
  let bytes = 0;
  const encoder = new TextEncoder();
  const encoded = segments.map((segment) => {
    if (
      typeof segment !== "string" ||
      !segment ||
      !segment.isWellFormed() ||
      /\p{Cc}/u.test(segment) ||
      segment === "." ||
      segment === ".."
    ) {
      throw new InvalidReferenceError();
    }
    // Refuse an oversized UTF-16 input before allocating its UTF-8 representation.
    if (segment.length > 4096) throw new InvalidReferenceError();
    bytes += encoder.encode(segment).byteLength;
    if (bytes > 4096) throw new InvalidReferenceError();
    return encodeURIComponent(segment).replace(
      /[!'()*]/g,
      (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  });
  return `/v1/secrets/${encoded.join("/")}`;
}

export function requestSignal(options) {
  try {
    if (
      !options ||
      typeof options !== "object" ||
      Array.isArray(options) ||
      Object.keys(options).some((key) => key !== "signal")
    ) {
      throw new ConfigurationError();
    }
    const { signal } = options;
    if (signal !== undefined) {
      Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted").get.call(signal);
    }
    return signal;
  } catch {
    throw new ConfigurationError();
  }
}
