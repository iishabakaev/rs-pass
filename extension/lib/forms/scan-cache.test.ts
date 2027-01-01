import { beforeEach, describe, expect, it } from "vitest";
import { SCAN_TTL_MS, ScanCache } from "./scan-cache";

const $ = (sel: string) => document.querySelector(sel) as HTMLInputElement;
const flush = () => new Promise((ok) => setTimeout(ok, 0));

const LOGIN = `<form id="f"><input id="u" autocomplete="username">
  <input id="p" type="password"></form>`;

let now = 0;
let cache: ScanCache;

beforeEach(() => {
  document.body.innerHTML = LOGIN;
  now = 0;
  cache = new ScanCache(() => now);
});

describe("ScanCache", () => {
  it("reuses one scan while focus moves through a form", () => {
    const scan = cache.for($("#u"));
    expect(scan.login?.password).toBe($("#p"));
    expect(cache.for($("#p"))).toBe(scan);
  });

  it("rescans after a field is added to the form", async () => {
    const scan = cache.for($("#u"));
    $("#p").insertAdjacentHTML("afterend", `<input id="c" autocomplete="one-time-code">`);
    await flush();
    const next = cache.for($("#u"));
    expect(next).not.toBe(scan);
    expect(next.login?.totp).toBe($("#c"));
  });

  it("rescans after a type change", async () => {
    cache.for($("#u"));
    $("#p").type = "text";
    await flush();
    expect(cache.for($("#u")).login?.password).toBeNull();
  });

  it("rescans for a field that was not usable at scan time", () => {
    $("#p").disabled = true;
    expect(cache.for($("#u")).login?.password).toBeNull();
    $("#p").disabled = false;
    expect(cache.for($("#p")).login?.password).toBe($("#p"));
  });

  it("rescans after the TTL", () => {
    const scan = cache.for($("#u"));
    now = SCAN_TTL_MS;
    expect(cache.for($("#u"))).not.toBe(scan);
  });
});
