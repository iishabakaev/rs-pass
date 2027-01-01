const PREFIX = "RP1";
const BODY = /^[A-Z2-7]{26}$/;

/** Secret Key as typed, scanned or dictated (any case, spaces or other separators, prefix
 * optional) in Emergency Kit form `RP1-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX`; anything that is not
 * 26 key characters comes back trimmed for the format check to reject. */
export function normalizeSecretKey(typed: string): string {
  const compact = typed.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const body = compact.startsWith(PREFIX) ? compact.slice(PREFIX.length) : compact;
  if (!BODY.test(body)) return typed.trim();
  const groups = [0, 5, 10, 15, 20].map((at, i) => body.slice(at, i === 4 ? 26 : at + 5));
  return [PREFIX, ...groups].join("-");
}
