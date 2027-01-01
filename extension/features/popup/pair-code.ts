const RANGE = 1_000_000;
/** Largest multiple of RANGE below 2^32; values above it would bias the modulo. */
const LIMIT = Math.floor(0x1_0000_0000 / RANGE) * RANGE;

type Fill = (buf: Uint32Array<ArrayBuffer>) => void;

const csprng: Fill = (buf) => {
  crypto.getRandomValues(buf);
};

/** Uniform 6-digit pairing code from the CSPRNG. */
export function randomPairCode(random: Fill = csprng): string {
  const buf = new Uint32Array(1);
  for (;;) {
    random(buf);
    const n = buf[0] ?? LIMIT;
    if (n < LIMIT) return String(n % RANGE).padStart(6, "0");
  }
}
