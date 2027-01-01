// SPDX-License-Identifier: MPL-2.0

export class SDKError extends Error {
  constructor(message = "connect SDK failure") {
    super(message);
    this.name = new.target.name;
  }
}

export class ConfigurationError extends SDKError {
  constructor() {
    super("invalid connect client configuration");
  }
}
export class InvalidReferenceError extends SDKError {
  constructor() {
    super("invalid connect reference");
  }
}
export class ClosedError extends SDKError {
  constructor() {
    super("connect client is closed");
  }
}
export class CancelledError extends SDKError {
  constructor() {
    super("connect request cancelled");
  }
}
export class TimeoutError extends SDKError {
  constructor() {
    super("connect request timed out");
  }
}
export class TransportError extends SDKError {
  constructor() {
    super("connect transport failed");
  }
}
export class ResponseTooLargeError extends SDKError {
  constructor() {
    super("connect response exceeds size limit");
  }
}
export class ResponseError extends SDKError {
  constructor() {
    super("invalid connect response");
  }
}
export class HTTPError extends SDKError {
  constructor(status) {
    super("connect returned a non-200 status");
    this.status = status;
  }
}
