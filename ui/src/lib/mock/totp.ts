import { BackendError, type TotpCode } from "../backend";

interface TotpParams {
  secret: string;
  algorithm: "SHA1" | "SHA256" | "SHA512";
  digits: number;
  period: number;
}

const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

function base32Decode(input: string): Uint8Array<ArrayBuffer> {
  const clean = input.toUpperCase().replace(/[\s=-]/g, "");
  const out: number[] = [];
  let bits = 0;
  let value = 0;
  for (const char of clean) {
    const idx = BASE32.indexOf(char);
    if (idx < 0) throw new BackendError("invalid_input");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

/** Accepts a bare base32 secret or an `otpauth://totp/...` URI. */
export function parseTotp(source: string, defaults?: Partial<TotpParams>): TotpParams {
  const base: TotpParams = {
    secret: source,
    algorithm: "SHA1",
    digits: 6,
    period: 30,
    ...defaults,
  };
  if (!source.startsWith("otpauth://")) return base;
  const url = new URL(source);
  if (url.hostname !== "totp") throw new BackendError("invalid_input");
  const params = url.searchParams;
  return {
    secret: params.get("secret") ?? "",
    algorithm: (params.get("algorithm")?.toUpperCase() as TotpParams["algorithm"]) ?? "SHA1",
    digits: Number(params.get("digits") ?? 6),
    period: Number(params.get("period") ?? 30),
  };
}

export async function computeTotp(params: TotpParams, nowMs = Date.now()): Promise<TotpCode> {
  const seconds = Math.floor(nowMs / 1000);
  const counter = BigInt(Math.floor(seconds / params.period));
  const code = await computeOtp(params, counter);
  return { code, remaining: params.period - (seconds % params.period), period: params.period };
}

/** Browser preview only; production OTP computation stays in Rust. */
export async function computeOtp(params: TotpParams, counter: bigint): Promise<string> {
  const message = new DataView(new ArrayBuffer(8));
  message.setBigUint64(0, counter);
  const key = await crypto.subtle.importKey(
    "raw",
    base32Decode(params.secret),
    { name: "HMAC", hash: `SHA-${params.algorithm.slice(3)}` },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, message.buffer));
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const binary = new DataView(mac.buffer).getUint32(offset) & 0x7fff_ffff;
  return String(binary % 10 ** params.digits).padStart(params.digits, "0");
}
