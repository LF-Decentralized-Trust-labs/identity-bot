// An answer that comes after its challenge ended is refused, whichever way the
// site checks it and whichever process checks it. And a sign-in nobody answered
// leaves nothing behind.
import assert from "node:assert";
import * as ed from "@noble/ed25519";
import {
  IdentityAgentVerifier,
  assertionDigest,
  canonicalAssertionBody,
  generateDevSiteIdentity,
  nonTransferableAidQb64,
  signCanonical,
  verifyLoginAssertion,
} from "../dist/index.js";

const priv = ed.utils.randomPrivateKey();
const pub = await ed.getPublicKeyAsync(priv);
const aid = nonTransferableAidQb64(pub);
const site = await generateDevSiteIdentity("http://relay.example");
const resolveKey = async () => pub;
const audience = "https://site.example";

const realNow = Date.now;
let ahead = 0;
Date.now = () => realNow() + ahead;

/** An answer signed at the moment it is sent, so only the challenge is old. */
async function answer(nonce) {
  const a = {
    v: "IALOGIN10JSON", t: "login-assertion", i: aid, relationship_aid_oobi: "o", audience, nonce,
    dt: new Date(Date.now()).toISOString(),
    disclosures: {}, presented_acdcs: [], p_kel: "log", site_aid: site.aid,
  };
  a.d = assertionDigest(a);
  a.sig = await signCanonical(canonicalAssertionBody(a), priv);
  return a;
}

const verifier = () => new IdentityAgentVerifier({ siteIdentity: site, resolveKey });
const ask = (v, requestScore) =>
  v.createChallenge({ audience, requestedDisclosures: [], requestScore, callbackUrl: `${audience}/cb` });
const expected = (nonce) => ({ expectedAudience: audience, expectedNonce: nonce, expectedSiteAid: site.aid });

const ways = {
  "the verifier that asked": (v, a, nonce) => v.verifyAssertion(a, expected(nonce)),
  "a verifier started since": (_, a, nonce) => verifier().verifyAssertion(a, expected(nonce)),
  "verifyLoginAssertion": (_, a, nonce) => verifyLoginAssertion(a, { ...expected(nonce), resolveKey }),
};
for (const [way, check] of Object.entries(ways)) {
  for (const [seconds, accepted] of [[290, true], [325, true], [332, false], [7 * 86400, false]]) {
    ahead = 0;
    const v = verifier();
    const { bundle } = await ask(v);
    ahead = seconds * 1000;
    const r = await check(v, await answer(bundle.nonce), bundle.nonce);
    assert.equal(r.valid, accepted, `${way}, ${seconds} seconds after the challenge: ${r.reason ?? "accepted"}`);
    if (!accepted) assert.equal(r.reason, "this sign-in has expired", way);
  }
}

// A challenge the site's Identity Agent made: its nonce does not say when it
// ends, so the site passes the challenge's expiry.
{
  ahead = 0;
  const challengeExpiry = new Date(Date.now() + 600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
  for (const [seconds, expiry, reason] of [
    [590, challengeExpiry, undefined],
    [625, challengeExpiry, undefined],
    [632, challengeExpiry, "this sign-in has expired"],
    [7 * 86400, challengeExpiry, "this sign-in has expired"],
    [0, "tomorrow", "bad challengeExpiry"],
    [0, null, "bad challengeExpiry"],
    [7 * 86400, undefined, undefined],
  ]) {
    ahead = seconds * 1000;
    const nonce = `from-the-identity-agent-${seconds}-${expiry}`;
    const opts = { ...expected(nonce), challengeExpiry: expiry };
    for (const r of [
      await verifyLoginAssertion(await answer(nonce), { ...opts, resolveKey }),
      await verifier().verifyAssertion(await answer(nonce), opts),
    ]) {
      assert.equal(r.reason, reason, `${seconds} seconds after, expiry ${expiry}`);
      assert.equal(r.valid, reason === undefined);
    }
  }
}

// The nonce is base64url like every nonce, and an answer can't give its challenge
// a later end.
{
  ahead = 0;
  const v = verifier();
  const { bundle } = await ask(v);
  assert.match(bundle.nonce, /^[A-Za-z0-9_-]{56}$/);
  ahead = 332_000;
  const raw = Buffer.from(bundle.nonce, "base64url");
  assert.equal(raw.readUIntBE(36, 6) * 1000, Date.parse(bundle.expiry));
  raw.writeUIntBE(Math.floor(Date.now() / 1000) + 300, 36, 6);
  assert.equal((await v.verifyAssertion(await answer(raw.toString("base64url")), expected(bundle.nonce))).reason, "nonce mismatch");
}

// A required score is held until the challenge ends, and the late answer is
// refused once the requirement is forgotten.
{
  ahead = 0;
  const v = verifier();
  const { bundle } = await ask(v, { min_score: 50, required: true });
  ahead = 290_000;
  await ask(v);
  assert.match((await v.verifyAssertion(await answer(bundle.nonce), expected(bundle.nonce))).reason, /none was measured/);
  ahead = 332_000;
  await ask(v);
  assert.equal(v.live.size, 2, "an ended challenge is kept");
  assert.equal((await v.verifyAssertion(await answer(bundle.nonce), expected(bundle.nonce))).reason, "this sign-in has expired");
}

// A clock that ran ahead and is put right brings no forgotten challenge back
// without what it required, and stops no sign-in started afterwards.
{
  ahead = 0;
  const v = verifier();
  const { bundle } = await ask(v, { min_score: 50, required: true });
  ahead = 86400_000;
  const meanwhile = await ask(v, { min_score: 50, required: true });
  ahead = 87000_000;
  await ask(v);
  ahead = 10_000;
  for (const { nonce } of [bundle, meanwhile.bundle]) {
    assert.equal((await v.verifyAssertion(await answer(nonce), expected(nonce))).reason, "this sign-in has expired");
  }
  const next = await ask(v);
  assert.equal((await v.verifyAssertion(await answer(next.bundle.nonce), expected(next.bundle.nonce))).valid, true);
}

// 2,000 sign-ins nobody answers, and one that was: their pages can read how they
// went for ten minutes after the end, and then nothing is left of them.
{
  ahead = 0;
  const v = verifier();
  const tokens = [];
  for (let n = 0; n < 2000; n++) tokens.push((await ask(v, { min_score: 50, required: true })).session_token);
  const answered = await ask(v);
  assert.equal((await v.handleCallback(await answer(answered.bundle.nonce), answered.session_token, () => "s")).ok, true);

  ahead = 14 * 60_000;
  await ask(v);
  assert.equal(v.getSessionState(tokens[0]).state, "expired");
  assert.equal(v.getSessionState(answered.session_token).state, "verified");
  assert.equal(v.live.size, 1);

  ahead = 17 * 60_000;
  await ask(v);
  assert.equal(v.getSessionState(tokens[0]), null);
  assert.equal(v.getSessionState(answered.session_token), null);
  assert.equal(v.sessionStore.sessions.size, 2, "only the two sign-ins started since are kept");
}

console.log("late answers: refused three ways, and 2,000 unanswered sign-ins leave nothing behind");
