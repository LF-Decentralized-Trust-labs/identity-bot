import { readRequestedScore } from "./canonical.js";

/** Why a site that requires a score is refused, or undefined where none is
 *  required. Nothing measures a score yet, so no sign-in meets a requirement. */
export function requiredScoreRefusal(requested: unknown): string | undefined {
  if (!requested) return undefined;
  try {
    if (!readRequestedScore(requested).required) return undefined;
  } catch (err) {
    return `the required score cannot be read: ${(err as Error).message}`;
  }
  return "this site requires a score, and no score can be checked yet";
}
