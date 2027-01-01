/** Shared wire IDs work in ordinary HTTP documents where randomUUID may be unavailable. */
export function randomId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export const isRequestId = (id: unknown): id is string =>
  typeof id === "string" && /^[0-9a-f]{32}$/.test(id);
