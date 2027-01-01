import { bytesToBase64Url } from "./bytes.js";
import { decodeBase64UrlStrict } from "./canonical.js";

// The nonce of a challenge says when the challenge ends: 32 random bytes, the four
// letters "ends", and the end in seconds since the epoch as six bytes, written in
// base64url like every nonce. Whoever checks the answer already holds the nonce,
// so it can refuse a late answer in any process and after a restart. The site
// compares the nonce with the one it kept, so an answer that names a later end is
// a mismatch.
const RANDOM = 32;
const MARK = [0x65, 0x6e, 0x64, 0x73]; // "ends"
const LENGTH = RANDOM + MARK.length + 6;

/** How far past its end a challenge is still answered, for clocks that differ:
 *  the core's ExpirySkew (identity-agent-core/login). */
export const EXPIRY_SKEW_MS = 30_000;

/** Why an answer that came after its challenge ended is refused. */
export const CHALLENGE_ENDED = "this sign-in has expired";

/** A nonce for a challenge that ends at `endsAtMs`. */
export function challengeNonce(endsAtMs: number): string {
  const raw = new Uint8Array(LENGTH);
  crypto.getRandomValues(raw.subarray(0, RANDOM));
  raw.set(MARK, RANDOM);
  let seconds = Math.floor(endsAtMs / 1000);
  for (let at = LENGTH - 1; at >= RANDOM + MARK.length; at--) {
    raw[at] = seconds % 256;
    seconds = Math.floor(seconds / 256);
  }
  return bytesToBase64Url(raw);
}

/** When the challenge `nonce` belongs to ends, in milliseconds since the epoch.
 *  Undefined for a nonce made elsewhere, which does not say. */
export function challengeEnd(nonce: string): number | undefined {
  const raw = decodeBase64UrlStrict(nonce, LENGTH);
  if (!raw || MARK.some((byte, at) => raw[RANDOM + at] !== byte)) return undefined;
  return raw.subarray(RANDOM + MARK.length).reduce((seconds, byte) => seconds * 256 + byte, 0) * 1000;
}
