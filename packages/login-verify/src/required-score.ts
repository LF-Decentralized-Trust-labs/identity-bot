import { readRequestedScore } from "./canonical.js";

/** The bands, the lowest first. */
const BANDS = ["red", "amber", "green"];

/** Why a sign-in does not meet the score its challenge required, or undefined
 *  when it does or none was required. Only `required: true` refuses: a site
 *  that asks without it reads the statement and decides itself. A statement
 *  that nothing was measured meets no requirement, whatever band it carries.
 *
 *  Who measured the score (`issuer`) and when (`score_as_of`) are for the site
 *  to judge. */
export function requiredScoreRefusal(
  requested: unknown,
  customData: Record<string, unknown> | null | undefined,
): string | undefined {
  if (requested === undefined || requested === null) return undefined;
  let asked;
  try {
    asked = readRequestedScore(requested);
  } catch (err) {
    return `the required score cannot be read: ${(err as Error).message}`;
  }
  const { minBand, minScore, required } = asked;
  if (!required) return undefined;
  if (minBand !== "" && !BANDS.includes(minBand)) {
    return "the required score cannot be read: min_band must be red, amber or green";
  }

  const said = (customData?.score_attestation ?? {}) as Record<string, unknown>;
  const measured = said.method !== "not_measured";
  const score = measured && typeof said.score === "number" ? said.score : undefined;
  const band = measured ? BANDS.indexOf(said.band as string) : -1;

  if (minScore !== 0) {
    if (score === undefined && band >= 0) {
      return `this site requires a score of at least ${minScore}, and this sign-in carries no number`;
    }
    if (score === undefined) return `this site requires a score of at least ${minScore}, and none was measured`;
    if (!(score >= minScore)) return `this site requires a score of at least ${minScore}, and this sign-in has ${score}`;
  }
  if (minBand !== "") {
    if (band < 0) return `this site requires a score in band ${minBand} or better, and none was measured`;
    if (band < BANDS.indexOf(minBand)) {
      return `this site requires a score in band ${minBand} or better, and this sign-in is in band ${BANDS[band]}`;
    }
  }
  if (score === undefined && band < 0) return "this site requires a score, and none was measured";
  return undefined;
}
