import { readRequestedScore } from "./canonical.js";

/** Why a site that requires an identity level is refused, or undefined where
 *  none is required. No identity level service provider is connected to confirm
 *  one, so no sign-in meets a requirement. */
export function requiredScoreRefusal(requested: unknown): string | undefined {
  if (!requested) return undefined;
  try {
    if (!readRequestedScore(requested).required) return undefined;
  } catch (err) {
    return `the required score cannot be read: ${(err as Error).message}`;
  }
  return "this site requires an identity level, and no identity level service provider is connected to confirm one";
}
