import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

// keytool streams only the public certificate. The pin comes from the protected environment.
const cert = new X509Certificate(readFileSync(0));
const fingerprint = cert.fingerprint256.replaceAll(":", "").toLowerCase();
if (fingerprint !== process.env.ANDROID_CERT_SHA256.toLowerCase() || /android\s+debug/i.test(cert.subject)) {
  throw new Error("Unexpected Android signing certificate");
}

const start = cert.validFromDate.getTime();
const end = cert.validToDate.getTime();
const now = Date.now();
if (!(start <= now && now < end)) {
  throw new Error("Android signing certificate is not currently valid");
}
if (end - now < 365 * 24 * 60 * 60 * 1000) {
  const expiry = cert.validToDate.toISOString();
  console.warn(`::warning::Android signing certificate expires at ${expiry}. Plan key migration to preserve app updates.`);
}
