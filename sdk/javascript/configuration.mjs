// SPDX-License-Identifier: MPL-2.0

import { X509Certificate } from "node:crypto";
import { checkServerIdentity, createSecureContext, rootCertificates } from "node:tls";
import { ConfigurationError, InvalidReferenceError } from "./errors.mjs";

const controls = /\p{Cc}/u;

export const HYBRID_TLS = Object.freeze({ minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768" });

function origin(endpoint, allowHTTP) {
  if (typeof endpoint !== "string" || !endpoint.isWellFormed() || /[\s\p{Cc}]/u.test(endpoint)) {
    throw new ConfigurationError();
  }
  const authority = endpoint.match(/^(https?):\/\/([^/?#@%\\]+)$/);
  if (!authority || authority[2].endsWith(":") || (authority[1] === "http" && !allowHTTP)) {
    throw new ConfigurationError();
  }
  const url = new URL(endpoint);
  if (!url.hostname || url.port === "0") throw new ConfigurationError();
  return {
    protocol: url.protocol,
    hostname: url.hostname.replace(/^\[|\]$/g, ""),
    port: url.port || (url.protocol === "https:" ? 443 : 80),
  };
}

function trust(ca, protocol) {
  let certificates = [...rootCertificates];
  if (ca !== undefined) {
    if (typeof ca !== "string") throw new ConfigurationError();
    certificates = ca.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g);
    if (
      !certificates ||
      ca.replace(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g, "").trim()
    ) {
      throw new ConfigurationError();
    }
    certificates = certificates.map((pem) => new X509Certificate(pem).toString());
  }
  return createSecureContext({
    ca: certificates,
    ...(protocol === "https:" && HYBRID_TLS),
  });
}

export function configuration(endpoint, token, options) {
  try {
    if (!options || typeof options !== "object" || Array.isArray(options))
      throw new ConfigurationError();
    if (Object.keys(options).some((key) => !["timeoutMs", "allowHTTP", "ca"].includes(key))) {
      throw new ConfigurationError();
    }
    const { timeoutMs = 30000, allowHTTP = false, ca } = options;
    if (
      typeof allowHTTP !== "boolean" ||
      !Number.isInteger(timeoutMs) ||
      timeoutMs < 1 ||
      timeoutMs > 2147483647
    ) {
      throw new ConfigurationError();
    }
    if (
      typeof token !== "string" ||
      token.length < 16 ||
      token.length > 65536 ||
      !/^[!-~]+$/.test(token) ||
      token.startsWith("rsst1-")
    ) {
      throw new ConfigurationError();
    }
    const address = origin(endpoint, allowHTTP);
    return {
      ...address,
      timeoutMs,
      secureContext: trust(ca, address.protocol),
      checkServerIdentity,
    };
  } catch {
    throw new ConfigurationError();
  }
}

export function requestPath(segments) {
  let bytes = 0;
  const encoded = segments.map((segment) => {
    if (
      typeof segment !== "string" ||
      !segment ||
      !segment.isWellFormed() ||
      controls.test(segment) ||
      segment === "." ||
      segment === ".."
    ) {
      throw new InvalidReferenceError();
    }
    bytes += Buffer.byteLength(segment, "utf8");
    if (bytes > 4096) throw new InvalidReferenceError();
    return encodeURIComponent(segment).replace(
      /[!'()*]/g,
      (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
    );
  });
  return `/v1/secrets/${encoded.join("/")}`;
}

export function requestSignal(options) {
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
    try {
      // The native getter checks the brand without accepting a signal-shaped object.
      Object.getOwnPropertyDescriptor(AbortSignal.prototype, "aborted").get.call(signal);
    } catch {
      throw new ConfigurationError();
    }
  }
  return signal;
}
