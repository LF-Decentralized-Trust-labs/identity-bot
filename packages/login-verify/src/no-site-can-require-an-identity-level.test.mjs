// No identity level service provider is connected, so a site that requires an
// identity level is refused, at the start where it asks through this package and
// at the answer however it checks that, whatever the sign-in says of a level. A site that asks
// without `required` is served.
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
  oidc,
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

const cannot = "this site requires an identity level, and no identity level service provider is connected to confirm one";
const statements = [
  undefined,
  { band: "red", method: "not_measured" },
  { band: "red", score: 5 },
  { band: "green", score: 90 },
];
const required = [{ required: true }, { min_score: 50, required: true }, { min_band: "red", required: true }, { min_band: "blue", required: true }];
const open = [undefined, null, false, "", 0, {}, { min_score: 50 }, { min_band: "green", required: false }];
const verifier = () => new IdentityAgentVerifier({ siteIdentity: site, resolveKey });
const ask = (v, requestScore) => v.createChallenge({ audience, requestedDisclosures: [], requestScore, callbackUrl: `${audience}/cb` });

for (const requestedScore of required) {
  const v = verifier();
  await assert.rejects(ask(v, requestedScore), { message: cannot });
  assert.equal(v.sessionStore.sessions.size, 0, "a refused challenge left a sign-in behind");
}

for (const statement of statements) {
  for (const requestedScore of [...required, ...open]) {
    const refused = required.includes(requestedScore);
    const what = `${JSON.stringify(requestedScore)} answered ${JSON.stringify(statement)}`;
    const v = verifier();
    const { bundle } = await ask(v);
    const expected = { expectedAudience: audience, expectedNonce: bundle.nonce, expectedSiteAid: site.aid, requestedScore };
    const page = await checkSignInInPage(
      { assertion: JSON.stringify(await signed(bundle, statement)), nonce: bundle.nonce, siteAid: site.aid },
      {
        agentUrl: "https://ia.example", expectedAudience: audience, consume: inMemoryConsumedNonces(), requestedScore: requestedScore ?? undefined,
        fetchFn: async () => ({ ok: true, json: async () => ({ public_key_b64: Buffer.from(pub).toString("base64url") }) }),
      },
    );
    for (const [way, r] of Object.entries({
      verifyLoginAssertion: await verifyLoginAssertion(await signed(bundle, statement), { ...expected, resolveKey }),
      verifyAssertion: await v.verifyAssertion(await signed(bundle, statement), expected),
      "in the page": page,
    })) {
      assert.equal(r.valid, !refused, `${way}: ${what}: ${r.reason}`);
      if (refused) assert.equal(r.reason, cannot, `${way}: ${what}`);
    }
  }
}
assert.match((await verifyLoginAssertion(await signed({ audience, nonce: "n" }), {
  expectedAudience: audience, expectedNonce: "n", expectedSiteAid: site.aid, resolveKey, requestedScore: { required: "yes" },
})).reason, /cannot be read/);

// A challenge kept in a store that required one is held to it.
{
  const v = verifier();
  const { bundle, session_token: token } = await ask(v);
  v.sessionStore.get(token).challenge.requested_score = { required: true };
  assert.deepEqual(await v.handleCallback(await signed(bundle, statements[3]), token, () => "s"), { ok: false, reason: cannot });
}

// A refusal for the score spends nothing, and a forged answer is refused for
// its signature, not for what it says about a score.
{
  const opts = {
    expectedAudience: audience, expectedNonce: "n", expectedSiteAid: site.aid, resolveKey,
    consume: inMemoryConsumedNonces(), requestedScore: { required: true },
  };
  const low = await signed({ audience, nonce: "n" }, { band: "red", score: 5 });
  assert.equal((await verifyLoginAssertion(low, opts)).valid, false);
  assert.equal((await verifyLoginAssertion(low, { ...opts, requestedScore: undefined })).valid, true, "the refusal spent the assertion");
  const raised = structuredClone(low);
  raised.custom_data.score_attestation.score = 90;
  assert.equal((await verifyLoginAssertion(raised, opts)).reason, "invalid signature");
}

// Over the mounted routes the site's page is told at the start.
{
  const app = express();
  mountIdentityAgentLoginRoutes(app, verifier());
  const server = app.listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  const start = (body) => fetch(`http://127.0.0.1:${server.address().port}/auth/ia/session`, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  for (const name of ["requestScore", "requestedScore", "requested_score"]) {
    const refused = await start({ [name]: { min_score: 50, required: true } });
    assert.equal(refused.status, 400, name);
    assert.deepEqual(await refused.json(), { error: cannot });
    for (const open of [{ min_score: 50 }, false, "", 0]) assert.equal((await start({ [name]: open })).status, 200, name);
  }
  server.close();
}

// What an ID token says of a level is not handed on; its other claims are.
{
  const ns = "https://identityagent.org/claims/";
  const said = oidc.disclosuresFromIDToken({
    name: "Ann", [`${ns}phone`]: "1",
    [`${ns}identity_level`]: "green", [`${ns}identity_level_score`]: "90", [`${ns}identity_level_issuer`]: "a-provider",
  });
  assert.deepEqual(said, { display_name: "Ann", phone: "1" });
}

console.log(`required identity level: refused at the start and ${statements.length * (required.length + open.length)} answers, each three ways`);
