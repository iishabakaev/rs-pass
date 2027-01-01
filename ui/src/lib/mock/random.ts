export function randomIndex(max: number): number {
  const limit = Math.floor(0x1_0000_0000 / max) * max;
  const buf = new Uint32Array(1);
  do {
    crypto.getRandomValues(buf);
  } while ((buf[0] ?? 0) >= limit);
  return (buf[0] ?? 0) % max;
}

export function pick<T>(items: readonly T[]): T {
  return items[randomIndex(items.length)] as T;
}
