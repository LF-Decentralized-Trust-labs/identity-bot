import * as ed from "@noble/ed25519";
import {
  assertionDigest,
  canonicalAssertionBody,
  canonicalChallengeBody,
  isBrowserKeyThumbprint,
  isFrontEndKind,
  nonTransferableAidQb64,
  randomToken,
  rfc3339Utc,
  signCanonical,
} from "./canonical.js";
import { CHALLENGE_ENDED, EXPIRY_SKEW_MS, challengeEnd, challengeNonce } from "./challenge-nonce.js";
import type { KeyResolver } from "./resolver.js";
import { consumedKey, inMemoryConsumedNonces, verifyLoginAssertion, type ConsumedNonces } from "./standalone-verify.js";
import { InMemorySessionStore } from "./session-store.js";
import { requiredScoreRefusal } from "./required-score.js";
import { buildLoginQrUrl } from "./qr-url.js";
import { AskAction } from "./types.js";
import type {
  CreateChallengeOptions,
  LoginAssertion,
  LoginChallenge,
  RequestedScore,
  SessionState,
  SiteIdentity,
  VerifyAssertionOptions,
  VerifyAssertionResult,
} from "./types.js";

export interface VerifierConfig {
  siteIdentity: SiteIdentity;
  sessionStore?: InMemorySessionStore;
  challengeTtlSeconds?: number;
  devRelayBaseUrl?: string;
  /** Establishes an asserter's key from the key log its assertion carries.
   *  Without one every assertion is refused; see `keyFromIdentityAgent`. */
  resolveKey?: KeyResolver;
  /** Remembers the assertions this verifier has accepted, so the same one is
   *  not accepted twice (a captured assertion is otherwise good for its whole
   *  freshness window). Defaults to a store for this process; a site served by
   *  more than one process gives them one shared store, or an assertion spent
   *  on one still spends on the others. */
  consumedAssertions?: ConsumedNonces;
}

/** The states in which a sign-in is still waiting for its answer. */
const CALLBACK_STATES = new Set<SessionState>(["created", "scanned", "connected"]);

export class IdentityAgentVerifier {
  private site: SiteIdentity;
  private store: InMemorySessionStore;
  private challengeTtl: number;
  private devRelayBaseUrl?: string;
  private resolveKey?: KeyResolver;
  private consumed: ConsumedNonces;
  /** Every challenge made here that can still be answered, by its nonce, with the score
   *  it requires, so `verifyAssertion` holds an answer to it whatever its caller
   *  names. */
  private live = new Map<string, { requires?: RequestedScore; until: number }>();
  /** The latest end of a challenge forgotten here. One that ended by then stays
   *  ended when the clock is put back, since what it required is gone. */
  private forgottenUntil = 0;
  private sweptAt = 0;

  constructor(config: VerifierConfig) {
    this.site = config.siteIdentity;
    this.store = config.sessionStore ?? new InMemorySessionStore();
    this.challengeTtl = config.challengeTtlSeconds ?? 300;
    this.devRelayBaseUrl = config.devRelayBaseUrl;
    this.resolveKey = config.resolveKey;
    this.consumed = config.consumedAssertions ?? inMemoryConsumedNonces();
  }

  get sessionStore(): InMemorySessionStore {
    return this.store;
  }

  async createChallenge(opts: CreateChallengeOptions): Promise<{
    bundle: LoginChallenge;
    session_token: string;
    relay_or_qr_url: string;
    qr_url: string;
    expires_at: string;
  }> {
    const sessionToken = opts.sessionToken ?? randomToken(16);
    const dt = rfc3339Utc(0);
    const expiresAt = rfc3339Utc(this.challengeTtl);
    const endsAt = Date.parse(expiresAt);
    const nonce = challengeNonce(endsAt);

    const challenge: LoginChallenge = {
      v: "ASK1",
      t: AskAction.login,
      site_aid: this.site.aid,
      site_oobi: this.site.oobiUrl,
      audience: opts.audience,
      nonce,
      dt,
      expiry: expiresAt,
      requested_disclosures: opts.requestedDisclosures,
      requested_credentials: opts.requestedCredentials ?? [],
      callback_url: opts.callbackUrl,
      session_token: sessionToken,
    };
    if (opts.requestScore) {
      challenge.requested_score = opts.requestScore;
    }
    if (opts.browserKey) {
      if (!isBrowserKeyThumbprint(opts.browserKey)) throw new Error("browserKey must be a browser key thumbprint");
      challenge.browser_key = opts.browserKey;
    }
    if (opts.frontEnd) {
      if (!isFrontEndKind(opts.frontEnd)) throw new Error("frontEnd must be 'browser' or 'installed_app'");
      challenge.front_end = opts.frontEnd;
    }

    const body = canonicalChallengeBody(challenge);
    challenge.sig = await signCanonical(body, this.site.privateKey);
    this.forgetEnded();
    this.live.set(nonce, {
      requires: challenge.requested_score?.required ? challenge.requested_score : undefined,
      until: endsAt,
    });

    // Copy-link / manual-entry fallback keeps the full OOBI form. The QR itself
    // is the minimal bundle pointer on the RP origin (== audience).
    const relayOrQrUrl = `${this.site.oobiUrl}?action=login&session=${sessionToken}`;
    const qrUrl = buildLoginQrUrl(opts.audience, sessionToken);

    this.store.set({
      token: sessionToken,
      state: "created",
      challenge,
      relayOrQrUrl,
      expiresAt,
    });

    return {
      bundle: challenge,
      session_token: sessionToken,
      relay_or_qr_url: relayOrQrUrl,
      qr_url: qrUrl,
      expires_at: expiresAt,
    };
  }

  /** Looks at all of them, when another challenge is made, at most once a second. */
  private forgetEnded(): void {
    const now = Date.now();
    if (Math.abs(now - this.sweptAt) < 1000) return;
    this.sweptAt = now;
    for (const [nonce, { until }] of this.live) {
      if (until + EXPIRY_SKEW_MS >= now) continue;
      this.live.delete(nonce);
      this.forgottenUntil = Math.max(this.forgottenUntil, until);
    }
  }

  getSessionState(token: string): { state: string; appSessionToken?: string } | null {
    const rec = this.store.get(token);
    if (!rec) return null;
    return {
      state: rec.state,
      appSessionToken: rec.appSessionToken,
    };
  }

  async verifyAssertion(
    assertion: LoginAssertion,
    opts: VerifyAssertionOptions,
  ): Promise<VerifyAssertionResult> {
    // The answer is held to what its own challenge required and to what the
    // caller names: the caller's request decides where the answer fails it.
    const made = this.live.get(opts.expectedNonce);
    if (!made && (challengeEnd(opts.expectedNonce) ?? Infinity) <= this.forgottenUntil) {
      return { valid: false, reason: CHALLENGE_ENDED };
    }
    const own = made?.requires;
    const failsTheCallers = requiredScoreRefusal(opts.requestedScore, assertion?.custom_data) !== undefined;
    // Only what this method promises to take: anything else on the caller's
    // object (a key of its own, a clock, a flag to skip the time check) is
    // not passed on to the verifier.
    return verifyLoginAssertion(assertion, {
      expectedAudience: opts.expectedAudience,
      expectedNonce: opts.expectedNonce,
      expectedSiteAid: opts.expectedSiteAid,
      expectedBrowserKey: opts.expectedBrowserKey,
      expectedFrontEnd: opts.expectedFrontEnd,
      requestedScore: own && !failsTheCallers ? own : opts.requestedScore,
      challengeExpiry: opts.challengeExpiry,
      maxSkewSeconds: opts.maxSkewSeconds,
      resolveKey: this.resolveKey,
      // Accepting an assertion spends it, whichever way it reached here.
      consume: this.consumed,
    });
  }

  async handleCallback(
    assertion: LoginAssertion,
    sessionToken: string,
    issueAppSession: (pairwiseAid: string, disclosures: Record<string, string>) => string,
  ): Promise<{ ok: boolean; reason?: string }> {
    const rec = this.store.get(sessionToken);
    if (!rec) {
      return { ok: false, reason: "unknown session" };
    }
    // Only a sign-in still waiting for its answer can be answered. An expired
    // or declined one stays that way, and a verified one is not verified
    // again by whatever is posted next.
    if (!CALLBACK_STATES.has(rec.state)) {
      return { ok: false, reason: `this sign-in is ${rec.state}, so it cannot be answered` };
    }

    const result = await this.verifyAssertion(assertion, {
      expectedAudience: rec.challenge.audience,
      expectedNonce: rec.challenge.nonce,
      expectedSiteAid: rec.challenge.site_aid,
      expectedBrowserKey: rec.challenge.browser_key,
      expectedFrontEnd: rec.challenge.front_end,
      requestedScore: rec.challenge.requested_score,
    });
    // A refused answer spends nothing: the sign-in stays as it was, and so does
    // the assertion (it is only claimed once everything else has passed).
    if (!result.valid || !result.pairwiseAID) {
      return { ok: false, reason: result.reason };
    }

    // Verifying took time, and another accepted answer may have settled this
    // sign-in meanwhile. From here to markVerified nothing waits, so the sign-in
    // is spent by exactly one accepted answer; the loser gives its assertion back.
    if (!CALLBACK_STATES.has(this.store.get(sessionToken)?.state as SessionState)) {
      await this.consumed.release?.(consumedKey(assertion));
      return { ok: false, reason: "this sign-in has already been answered" };
    }

    // The assertion is spent by now. If the site cannot finish the sign-in, give
    // it back so the person's Identity Agent can post it again.
    try {
      const appToken = issueAppSession(result.pairwiseAID, result.disclosures ?? {});
      this.store.markVerified(sessionToken, result, result.pairwiseAID, appToken);
    } catch (err) {
      await this.consumed.release?.(consumedKey(assertion));
      throw err;
    }
    return { ok: true };
  }
}

/**
 * Generate a development site identity: an Ed25519 keypair named by a
 * non-transferable identifier (code B), which is the key itself.
 *
 * Development only. The identifier is real and anyone can check a signature
 * under it, but it has no key log and can never rotate, and an Identity Agent
 * checks a site's key log, so it refuses every challenge this signs. A real site
 * signs in people through its organisation's Identity Agent: its sign-in
 * identity is an asset of that agent, which serves the site's key log and
 * checks people's key logs (`keyFromIdentityAgent`).
 */
export async function generateDevSiteIdentity(relayBaseUrl: string): Promise<SiteIdentity> {
  const privateKey = ed.utils.randomPrivateKey();
  const publicKey = await ed.getPublicKeyAsync(privateKey);
  const aid = nonTransferableAidQb64(publicKey);
  const oobiUrl = `${relayBaseUrl}/oobi/${aid}`;
  return { aid, publicKey, privateKey, oobiUrl };
}

export { assertionDigest, canonicalAssertionBody, canonicalChallengeBody };