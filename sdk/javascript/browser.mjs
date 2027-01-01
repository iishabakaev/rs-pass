// SPDX-License-Identifier: MPL-2.0

import { configuration, requestPath, requestSignal } from "./browser-configuration.mjs";
import { request } from "./browser-transport.mjs";
import { ClosedError } from "./errors.mjs";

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
  toString() {
    return "[connect Client]";
  }
  toJSON() {
    return "[connect Client]";
  }
}
