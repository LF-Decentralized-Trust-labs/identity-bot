// A site that requires a score is never told "valid" about a sign-in that does
// not meet it: none was measured, or the one measured is lower. That holds
// whichever way the site checks the answer. A site that asks without
// `required` is answered as before and decides itself.
import assert from "node:assert";
import express from "express";
import * as ed from "@noble/ed25519";
import {
  IdentityAgentVerifier,
  assertionDigest,
  canonicalAssertionBody,
  generateDevSiteIdentity,
  inMemoryConsumedNonces,
  mountIdentityAgentLoginRoutes,
  nonTransferableAidQb64,
  signCanonical,
  verifyLoginAssertion,
} from "../dist/index.js";
import { checkSignInInPage } from "../dist/browser.js";

const priv = ed.utils.randomPrivateKey();
const pub = await ed.getPublicKeyAsync(priv);
const aid = nonTransferableAidQb64(pub);
const site = await generateDevSiteIdentity("http://relay.example");
const resolveKey = async () => pub;
const audience = "https://site.example";

async function signed(challenge, statement) {
  const a = {
    v: "IALOGIN10JSON", t: "login-assertion", i: aid, relationship_aid_oobi: "o",
    audience: challenge.audience, nonce: challenge.nonce,
    dt: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    disclosures: {}, presented_acdcs: [], p_kel: "log", site_aid: site.aid,
    ...(statement ? { custom_data: { score_attestation: statement } } : {}),
  };
  a.d = assertionDigest(a);
  a.sig = await signCanonical(canonicalAssertionBody(a), priv);
  return a;
}

const notMeasured = { band: "red", method: "not_measured" };
const none = /none was measured/;
const noNumber = /at least 50, and this sign-in carries no number/;
const cases = [
  // what the site asks, what the sign-in says, the refusal (undefined: accepted)
  [{ min_score: 50, required: true }, notMeasured, none],
  [{ min_score: 50, required: true }, { ...notMeasured, band: "green", score: 90 }, none],
  [{ min_score: 50, required: true }, undefined, none],
  [{ min_score: 50, required: true }, { band: "green" }, noNumber],
  [{ min_score: 50, required: true }, { band: "green", score: "90" }, noNumber],
  [{ min_score: 50, required: true }, { band: "amber", score: 49 }, /at least 50, and this sign-in has 49/],
  [{ min_score: 50, required: true }, { band: "amber", score: 50 }, undefined],
  [{ min_band: "red", required: true }, notMeasured, none],
  [{ min_band: "amber", required: true }, { band: "red", score: 20 }, /amber or better, and this sign-in is in band red/],
  [{ min_band: "amber", required: true }, { band: "green" }, undefined],
  [{ min_band: "green", min_score: 50, required: true }, { band: "amber", score: 60 }, /band green or better/],
  [{ min_band: "blue", required: true }, { band: "green", score: 90 }, /cannot be read/],
  [{ required: true }, notMeasured, none],
  [{ required: true }, { band: "red", score: 5 }, undefined],
  // Not required: as before.
  [{ min_score: 50 }, notMeasured, undefined],
  [{ min_score: 50, required: false }, { band: "red", score: 5 }, undefined],
  [undefined, notMeasured, undefined],
];

for (const [requestScore, statement, refusal] of cases) {
  const what = `${JSON.stringify(requestScore)} answered ${JSON.stringify(statement)}`;
  const judge = (ok, reason, way) => {
    assert.equal(ok, refusal === undefined, `${way}: ${what}: ${ok ? "accepted" : reason}`);
    if (refusal) assert.match(reason, refusal, `${way}: ${what}`);
  };
  const v = new IdentityAgentVerifier({ siteIdentity: site, resolveKey });
  const ask = () => v.createChallenge({ audience, requestedDisclosures: [], requestScore, callbackUrl: `${audience}/cb` });

  const one = await ask();
  let issued = 0;
  const called = await v.handleCallback(await signed(one.bundle, statement), one.session_token, () => (issued++, "app-session"));
  judge(called.ok, called.reason, "the callback");
  assert.equal(issued, refusal ? 0 : 1, `${what}: ${issued} sessions issued`);

  // The verifier knows what its own challenge required, whether or not it is told.
  const two = await ask();
  const expected = { expectedAudience: audience, expectedNonce: two.bundle.nonce, expectedSiteAid: site.aid };
  const direct = await v.verifyAssertion(await signed(two.bundle, statement), expected);
  judge(direct.valid, direct.reason, "verifyAssertion");

  const alone = await verifyLoginAssertion(await signed(two.bundle, statement), { ...expected, resolveKey, requestedScore: requestScore });
  judge(alone.valid, alone.reason, "verifyLoginAssertion");
}

// What the challenge required holds whatever score the caller names, and a caller
// that names a higher one is held to that.
{
  const own = { min_score: 50, required: true };
  for (const [requestScore, requestedScore, statement, refusal] of [
    [own, { min_score: 50 }, notMeasured, none],
    [own, {}, notMeasured, none],
    [own, { min_score: 10, required: true }, { band: "red", score: 20 }, /at least 50, and this sign-in has 20/],
    [own, { min_score: 80, required: true }, { band: "amber", score: 60 }, /at least 80, and this sign-in has 60/],
    [own, { min_score: 10, required: true }, { band: "amber", score: 60 }, undefined],
    [undefined, own, notMeasured, none],
  ]) {
    const v = new IdentityAgentVerifier({ siteIdentity: site, resolveKey });
    const { bundle } = await v.createChallenge({ audience, requestedDisclosures: [], requestScore, callbackUrl: `${audience}/cb` });
    const r = await v.verifyAssertion(await signed(bundle, statement), {
      expectedAudience: audience, expectedNonce: bundle.nonce, expectedSiteAid: site.aid, requestedScore,
    });
    const what = `required ${JSON.stringify(requestScore)}, caller names ${JSON.stringify(requestedScore)}`;
    assert.equal(r.valid, refusal === undefined, `${what}: ${r.reason}`);
    if (refusal) assert.match(r.reason, refusal, what);
  }
}

// A refusal for the score spends nothing, and a forged answer is refused for
// its signature, not for what it says about a score.
{
  const challenge = { audience, nonce: "n" };
  const opts = {
    expectedAudience: audience, expectedNonce: "n", expectedSiteAid: site.aid, resolveKey,
    consume: inMemoryConsumedNonces(), requestedScore: { min_score: 50, required: true },
  };
  const low = await signed(challenge, { band: "red", score: 5 });
  assert.equal((await verifyLoginAssertion(low, opts)).valid, false);
  assert.equal((await verifyLoginAssertion(low, { ...opts, requestedScore: undefined })).valid, true, "the refusal spent the assertion");
  const raised = structuredClone(low);
  raised.custom_data.score_attestation.score = 90;
  assert.equal((await verifyLoginAssertion(raised, opts)).reason, "invalid signature");
}

// A page with no back end names what it required.
for (const [statement, refusal] of [[notMeasured, none], [{ band: "green", score: 80 }, undefined]]) {
  const r = await checkSignInInPage(
    { assertion: JSON.stringify(await signed({ audience, nonce: "n" }, statement)), nonce: "n", siteAid: site.aid },
    {
      agentUrl: "https://ia.example", expectedAudience: audience, consume: inMemoryConsumedNonces(),
      requestedScore: { min_score: 50, required: true },
      fetchFn: async () => ({ ok: true, json: async () => ({ public_key_b64: Buffer.from(pub).toString("base64url") }) }),
    },
  );
  assert.equal(r.valid, refusal === undefined, `in the page: ${r.reason}`);
  if (refusal) assert.match(r.reason, refusal);
}

// Over the mounted routes: the refusal and its reason reach whoever posted the
// answer, the sign-in stays open, and a page is told when the score was met.
{
  const v = new IdentityAgentVerifier({ siteIdentity: site, resolveKey });
  const app = express();
  mountIdentityAgentLoginRoutes(app, v);
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const root = `http://127.0.0.1:${server.address().port}`;
  const send = (path, body) => fetch(root + path, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  const start = async (requestScore) => {
    const { session_token: token } = await (await send("/auth/ia/session", { requestScore })).json();
    const challenge = await (await fetch(`${root}/i/${token}`)).json();
    return {
      answer: async (statement) => send(`/auth/ia/callback?session=${token}`, await signed(challenge, statement)),
      read: async () => (await fetch(`${root}/auth/ia/session/${token}`)).json(),
    };
  };
  for (const name of ["requestScore", "requestedScore", "requested_score"]) {
    const { session_token: token } = await (await send("/auth/ia/session", { [name]: { min_score: 50, required: true } })).json();
    const challenge = await (await fetch(`${root}/i/${token}`)).json();
    assert.equal(challenge.requested_score?.required, true, `${name}: the challenge does not require the score`);
  }
  const required = await start({ min_score: 50, required: true });
  const refused = await required.answer(notMeasured);
  assert.equal(refused.status, 401);
  assert.match((await refused.json()).error, none);
  assert.deepEqual(await required.read(), { state: "created" });
  assert.equal((await required.answer({ band: "green", score: 80 })).status, 200);
  const met = await required.read();
  assert.equal(met.state, "verified");
  assert.equal(met.score_met, true);

  const asked = await start({ min_score: 50 });
  assert.equal((await asked.answer(notMeasured)).status, 200);
  assert.equal("score_met" in (await asked.read()), false, "a page that required nothing was told a score was met");
  server.close();
}

console.log(`required score: ${cases.length} cases, each three ways, and over the mounted routes`);
