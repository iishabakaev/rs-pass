// SPDX-License-Identifier: MPL-2.0

import {
  CancelledError,
  HTTPError,
  ResponseError,
  ResponseTooLargeError,
  SDKError,
  TimeoutError,
  TransportError,
} from "./errors.mjs";
import { decodeResponse, MAX_RESPONSE } from "./response.mjs";

function responseLength(response) {
  const encoding = response.headers.get("content-encoding");
  const length = response.headers.get("content-length");
  if (
    (encoding !== null && encoding.toLowerCase() !== "identity") ||
    (length !== null && !/^[0-9]+$/.test(length))
  ) {
    throw new ResponseError();
  }
  if (length !== null && Number(length) > MAX_RESPONSE) throw new ResponseTooLargeError();
  return length === null ? undefined : Number(length);
}

async function readBody(response, property) {
  const length = responseLength(response);
  if (!response.body) throw new ResponseError();
  const reader = response.body.getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE) throw new ResponseTooLargeError();
      chunks.push(value);
    }
    if (length !== undefined && length !== size) throw new ResponseError();
    const body = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      body.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return decodeResponse(body, property);
  } finally {
    // Do not await cancellation: a failing body must not hold up the fixed error.
    reader.cancel().catch(() => {});
    reader.releaseLock();
    chunks.length = 0;
  }
}

export async function request(configuration, token, path, property, callerSignal) {
  if (callerSignal?.aborted) throw new CancelledError();
  const controller = new AbortController();
  // Native dependent signals cannot be suppressed by a caller's abort-event listener.
  const signal = callerSignal
    ? AbortSignal.any([callerSignal, controller.signal])
    : controller.signal;
  let timedOut = false;
  const timer = setTimeout(() => {
    if (signal.aborted) return;
    timedOut = true;
    controller.abort();
  }, configuration.timeoutMs);
  try {
    const response = await configuration.fetch(`${configuration.origin}${path}`, {
      method: "GET",
      headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
      mode: "same-origin",
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      signal,
    });
    if (response.status === 0) throw new TransportError();
    if (response.status !== 200) throw new HTTPError(response.status);
    return await readBody(response, property);
  } catch (error) {
    if (timedOut) throw new TimeoutError();
    if (callerSignal?.aborted) throw new CancelledError();
    if (error instanceof SDKError) throw error;
    throw new TransportError();
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}
