/**
 * RFC 6238 TOTP over RFC 4226 HOTP, on WebCrypto.
 *
 * Written here rather than pulled in: the algorithm is small, and every
 * authenticator app in practice expects exactly these defaults — SHA-1, a
 * 30-second step and 6 digits. Changing them breaks scanning.
 */
const DIGITS = 6;
const PERIOD = 30;
const ALGORITHM = "SHA-1";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function generateSecret(bytes = 20): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(bytes)));
}

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";

  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(value << (5 - bits)) & 31];

  return output;
}

export function base32Decode(input: string): Uint8Array {
  const clean = input.toUpperCase().replace(/=+$/, "").replace(/\s/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];

  for (const char of clean) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) throw new Error("Invalid base32 character in TOTP secret");
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return new Uint8Array(out);
}

async function hotp(secret: Uint8Array, counter: number): Promise<string> {
  // Counter is a 64-bit big-endian integer. JavaScript numbers cover the
  // relevant range for any realistic clock, so the high word is derived by
  // division rather than bit ops, which are 32-bit.
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 2 ** 32));
  view.setUint32(4, counter >>> 0);

  const key = await crypto.subtle.importKey(
    "raw",
    secret as unknown as ArrayBuffer,
    { name: "HMAC", hash: ALGORITHM },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, buf));

  const offset = mac[mac.length - 1]! & 0x0f;
  const binary =
    ((mac[offset]! & 0x7f) << 24) |
    ((mac[offset + 1]! & 0xff) << 16) |
    ((mac[offset + 2]! & 0xff) << 8) |
    (mac[offset + 3]! & 0xff);

  return String(binary % 10 ** DIGITS).padStart(DIGITS, "0");
}

export async function generateTotp(secret: string, at: number = Date.now()): Promise<string> {
  return hotp(base32Decode(secret), Math.floor(at / 1000 / PERIOD));
}

/**
 * Verifies a code, allowing one step either side to absorb clock drift.
 *
 * A wider window would meaningfully enlarge the guessing surface: each extra
 * step is another valid six-digit code.
 */
export async function verifyTotp(
  secret: string,
  code: string,
  opts?: { at?: number; window?: number },
): Promise<boolean> {
  const trimmed = code.trim();
  if (!/^\d{6}$/.test(trimmed)) return false;

  const at = opts?.at ?? Date.now();
  const window = opts?.window ?? 1;
  const counter = Math.floor(at / 1000 / PERIOD);
  const key = base32Decode(secret);

  let matched = false;
  for (let drift = -window; drift <= window; drift++) {
    const candidate = await hotp(key, counter + drift);
    // No early return: comparing every candidate keeps the work constant
    // regardless of which step matched.
    matched = timingSafeEqual(candidate, trimmed) || matched;
  }
  return matched;
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** otpauth:// URI, which is what authenticator apps scan. */
export function totpUri(args: { secret: string; label: string; issuer: string }): string {
  const label = encodeURIComponent(args.label);
  const params = new URLSearchParams({
    secret: args.secret,
    issuer: args.issuer,
    algorithm: ALGORITHM.replace("-", ""),
    digits: String(DIGITS),
    period: String(PERIOD),
  });
  return `otpauth://totp/${encodeURIComponent(args.issuer)}:${label}?${params.toString()}`;
}
