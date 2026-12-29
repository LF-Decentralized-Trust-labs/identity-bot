import { readAssertion, requiredScoreRefusal, type RequestedScore } from "@identity-agent/login-verify/browser";
import type { PageSessionRead } from "./pageSession.js";

/** Why a verified sign-in does not meet the score the button required, or
 *  undefined when it does or none was required. The assertion says, where the
 *  page was handed it; otherwise the site's back end does, which checked it.
 *  An answer that says neither is refused. */
export function scoreProblem(requested: RequestedScore | undefined, read: PageSessionRead | undefined): string | undefined {
  if (!requested?.required) return undefined;
  if (read?.assertion) {
    try {
      return requiredScoreRefusal(requested, readAssertion(read.assertion).custom_data);
    } catch (err) {
      return `the answer to this sign-in cannot be read: ${(err as Error).message}`;
    }
  }
  return read?.scoreMet ? undefined : "this site requires a score, and the answer does not say that it was met";
}
