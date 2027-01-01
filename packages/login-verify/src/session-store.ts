import type { SessionRecord, SessionState } from "./types.js";

/** How long a sign-in is kept after its challenge ended, answered or not, so its
 *  page can still read how it went. */
const KEPT_AFTER_ITS_END_MS = 10 * 60 * 1000;

export class InMemorySessionStore {
  private sessions = new Map<string, SessionRecord>();
  private sweptAt = 0;

  /** Forgets the sign-ins that ended long enough ago. Runs when another one
   *  starts, at most once a second. */
  private sweep(): void {
    const now = Date.now();
    if (Math.abs(now - this.sweptAt) < 1000) return;
    this.sweptAt = now;
    for (const [token, rec] of this.sessions) {
      if (Date.parse(rec.expiresAt) + KEPT_AFTER_ITS_END_MS < now) this.sessions.delete(token);
    }
  }

  set(record: SessionRecord): void {
    this.sweep();
    this.sessions.set(record.token, record);
  }

  get(token: string): SessionRecord | undefined {
    const rec = this.sessions.get(token);
    if (!rec) return undefined;
    if (rec.state !== "verified" && rec.state !== "declined" && Date.parse(rec.expiresAt) < Date.now()) {
      rec.state = "expired";
    }
    return rec;
  }

  updateState(token: string, state: SessionState): SessionRecord | undefined {
    const rec = this.get(token);
    if (!rec) return undefined;
    rec.state = state;
    return rec;
  }

  markVerified(
    token: string,
    result: SessionRecord["verifiedResult"],
    pairwiseAid: string,
    appSessionToken: string,
  ): SessionRecord | undefined {
    const rec = this.get(token);
    if (!rec) return undefined;
    rec.state = "verified";
    rec.verifiedResult = result;
    rec.pairwiseAid = pairwiseAid;
    rec.appSessionToken = appSessionToken;
    return rec;
  }

  getNonce(token: string): string | undefined {
    return this.sessions.get(token)?.challenge.nonce;
  }
}