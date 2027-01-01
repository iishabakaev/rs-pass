import { describe, expect, it } from "vitest";
import { fromBase64url, optionsToJson, toBase64url } from "./webauthn-json";

const bytes = (...b: number[]) => new Uint8Array(b);
const back = (s: unknown) => [...new Uint8Array(fromBase64url(s as string))];

describe("base64url", () => {
  it("round-trips without padding and with url-safe characters", () => {
    const data = bytes(0xfb, 0xff, 0xbf, 0x00, 0x01);
    const s = toBase64url(data);
    expect(s).toBe("-_-_AAE");
    expect(back(s)).toEqual([...data]);
    expect(toBase64url(new ArrayBuffer(0))).toBe("");
  });

  it("encodes only the view's window of the buffer", () => {
    const buf = bytes(9, 9, 1, 2, 3, 9).buffer;
    expect(back(toBase64url(new Uint8Array(buf, 2, 3)))).toEqual([1, 2, 3]);
    expect(back(toBase64url(new DataView(buf, 2, 3)))).toEqual([1, 2, 3]);
  });

  it("accepts padded input and rejects other alphabets", () => {
    expect(back("AQI=")).toEqual([1, 2]);
    expect(() => fromBase64url("a+b/")).toThrow(TypeError);
  });
});

describe("optionsToJson", () => {
  it("turns every BufferSource into base64url and keeps the rest", () => {
    const json = optionsToJson({
      rp: { id: "bank.test", name: "Bank" },
      user: { id: bytes(1, 2, 3).buffer, name: "alice", displayName: "Alice" },
      challenge: bytes(4, 5, 6),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ type: "public-key", id: new Uint16Array([0x0201]) }],
      timeout: 60_000,
      extensions: { credProps: true, prf: { eval: { first: bytes(7) } } },
    });
    expect(json).toEqual({
      rp: { id: "bank.test", name: "Bank" },
      user: { id: "AQID", name: "alice", displayName: "Alice" },
      challenge: "BAUG",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      excludeCredentials: [{ type: "public-key", id: "AQI" }],
      timeout: 60_000,
      extensions: { credProps: true, prf: { eval: { first: "Bw" } } },
    });
    expect(back((json.user as { id: string }).id)).toEqual([1, 2, 3]);
  });

  it("drops what JSON cannot carry", () => {
    const json = optionsToJson({
      challenge: bytes(1),
      allowCredentials: [undefined],
      timeout: Number.NaN,
      userVerification: undefined,
      hook: () => 1,
    });
    expect(json).toEqual({ challenge: "AQ", allowCredentials: [null] });
  });
});
