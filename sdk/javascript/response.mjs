// SPDX-License-Identifier: MPL-2.0

import { ResponseError, ResponseTooLargeError } from "./errors.mjs";

export const MAX_RESPONSE = 16 * 1024 * 1024;

export function responseLength(response) {
  const encodings = response.headersDistinct["content-encoding"] ?? [];
  const lengths = response.headersDistinct["content-length"] ?? [];
  if (encodings.length > 1 || (encodings.length && encodings[0].toLowerCase() !== "identity")) {
    throw new ResponseError();
  }
  if (lengths.length > 1 || (lengths.length && !/^[0-9]+$/.test(lengths[0])))
    throw new ResponseError();
  const length = lengths.length ? Number(lengths[0]) : undefined;
  if (length > MAX_RESPONSE) throw new ResponseTooLargeError();
  return length;
}

// Only the connect grammar is accepted: one outer key and a string or string map.
// JSON.parse decodes individual strings; no nested/unbounded-depth object is parsed.
export function decodeResponse(body, property) {
  try {
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body);
    let offset = 0;
    const whitespace = () => {
      while (offset < text.length && " \t\r\n".includes(text[offset])) offset++;
    };
    const take = (character) => {
      whitespace();
      if (text[offset++] !== character) throw new ResponseError();
    };
    const string = () => {
      whitespace();
      const start = offset;
      if (text[offset++] !== '"') throw new ResponseError();
      while (offset < text.length) {
        const character = text[offset++];
        if (character === "\\") offset++;
        else if (character === '"') {
          const value = JSON.parse(text.slice(start, offset));
          if (!value.isWellFormed()) throw new ResponseError();
          return value;
        }
      }
      throw new ResponseError();
    };
    take("{");
    if (string() !== property) throw new ResponseError();
    take(":");
    const result = property === "value" ? string() : fields();
    take("}");
    whitespace();
    if (offset !== text.length) throw new ResponseError();
    return result;

    function fields() {
      const result = Object.create(null);
      take("{");
      whitespace();
      if (text[offset] !== "}") {
        for (;;) {
          const key = string();
          if (Object.hasOwn(result, key)) throw new ResponseError();
          take(":");
          result[key] = string();
          whitespace();
          if (text[offset] !== ",") break;
          offset++;
        }
      }
      take("}");
      return result;
    }
  } catch {
    throw new ResponseError();
  }
}
