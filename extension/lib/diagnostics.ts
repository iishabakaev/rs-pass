import type { NativeClient } from "./bridge/native-client";
import { type ErrorCode, isErrorCode, METHODS, type Method } from "./bridge/protocol";
import { diagnosticCode } from "./diagnostic-code";

export const MAX_DIAGNOSTIC_ENTRIES = 100;

export interface DiagnosticEvent {
  event: "request_failed" | "disconnected";
  method: Exclude<Method, "diagnostics_push"> | null;
  code: ErrorCode;
}

export interface DiagnosticEntry extends DiagnosticEvent {
  /** Unix milliseconds. */
  at: number;
}

export interface DiagnosticSnapshot {
  version: string;
  entries: DiagnosticEntry[];
}

const isOperation = (value: unknown): value is DiagnosticEvent["method"] =>
  typeof value === "string" && value !== "diagnostics_push" && METHODS.includes(value as Method);

const isManifestVersion = (value: string): boolean =>
  /^\d{1,5}(\.\d{1,5}){0,3}$/.test(value) &&
  value.split(".").every((part) => Number(part) <= 65535);

/** Fixed vocabulary only: never retain an Error, request params, site or item data. */
export class DiagnosticBuffer {
  #version: string;
  #entries: DiagnosticEntry[] = [];
  #now: () => number;
  #revision = 0;

  constructor(version: string, now: () => number = Date.now) {
    this.#version = isManifestVersion(version) ? version : "0";
    this.#now = now;
  }

  record(entry: DiagnosticEvent): void {
    if (!isErrorCode(entry.code) || entry.code === "locked" || entry.code === "not_paired") return;
    if (entry.event === "disconnected") {
      if (entry.method !== null || !["host_missing", "desktop_not_running"].includes(entry.code))
        return;
    } else if (entry.event !== "request_failed" || !isOperation(entry.method)) {
      return;
    }
    const at = this.#now();
    if (!Number.isSafeInteger(at) || at <= 0) return;
    this.#entries.push({ at, event: entry.event, method: entry.method, code: entry.code });
    this.#entries.splice(0, Math.max(0, this.#entries.length - MAX_DIAGNOSTIC_ENTRIES));
    this.#revision++;
  }

  get revision(): number {
    return this.#revision;
  }

  snapshot(): DiagnosticSnapshot {
    return { version: this.#version, entries: this.#entries.map((entry) => ({ ...entry })) };
  }

  clear(): void {
    this.#entries = [];
    this.#revision++;
  }
}

/** Best-effort local delivery: failed pushes wait for another successful native request. */
export class DiagnosticRelay {
  #buffer: DiagnosticBuffer;
  #client: Pick<NativeClient, "request">;
  #sent = -1;
  #inFlight: Promise<void> | null = null;
  #available = false;
  #forcePending = false;

  constructor(buffer: DiagnosticBuffer, client: Pick<NativeClient, "request">) {
    this.#buffer = buffer;
    this.#client = client;
  }

  setAvailable(available: boolean): void {
    this.#available = available;
  }

  flush(force = false): Promise<void> {
    if (!this.#available) return Promise.resolve();
    if (this.#inFlight) {
      this.#forcePending ||= force;
      return this.#inFlight;
    }
    const revision = this.#buffer.revision;
    if (!force && this.#sent === revision) return Promise.resolve();
    this.#inFlight = this.#client
      .request("diagnostics_push", this.#buffer.snapshot())
      .then(
        () => {
          this.#sent = revision;
        },
        () => {},
      )
      .finally(() => {
        this.#inFlight = null;
        const force = this.#forcePending;
        this.#forcePending = false;
        // An error or Clear while sending must not leave the desktop with an older snapshot.
        if (force || (this.#sent === revision && this.#buffer.revision !== revision))
          void this.flush(force);
      });
    return this.#inFlight;
  }
}

export function diagnosticText(snapshot: DiagnosticSnapshot): string {
  const lines = [
    "rs-pass browser extension diagnostic report",
    `extension version: ${snapshot.version}`,
    `entries: ${snapshot.entries.length} (latest ${MAX_DIAGNOSTIC_ENTRIES}, memory only)`,
    "time: Unix milliseconds; operation and error codes only\n",
    ...snapshot.entries.map((e) => {
      const code = diagnosticCode(e.method, e.code);
      return `${e.at} ${e.event} ${e.method ?? "native_host"} ${e.code}${code ? ` [${code}]` : ""}`;
    }),
  ];
  return `${lines.join("\n")}\n`;
}
