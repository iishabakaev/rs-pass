// SPDX-License-Identifier: MPL-2.0

import { inspect } from "node:util";
import { configuration, requestPath, requestSignal } from "./configuration.mjs";
import { ClosedError } from "./errors.mjs";
import { request } from "./transport.mjs";

export * from "./errors.mjs";

export class Client {
  #configuration;
  #token;

  constructor(endpoint, token, options = {}) {
    this.#configuration = configuration(endpoint, token, options);
    this.#token = token;
  }

  async read(vault, item, field, options = {}) {
    return this.#read([vault, item, field], "value", options);
  }

  async fields(vault, item, options = {}) {
    return this.#read([vault, item], "fields", options);
  }

  async #read(segments, property, options) {
    if (this.#token === undefined) throw new ClosedError();
    const path = requestPath(segments);
    const signal = requestSignal(options);
    return request(this.#configuration, this.#token, path, property, signal);
  }

  close() {
    this.#token = undefined;
  }
  [Symbol.dispose]() {
    this.close();
  }
  toString() {
    return "[connect Client]";
  }
  toJSON() {
    return "[connect Client]";
  }
  [inspect.custom]() {
    return this.toString();
  }
}
