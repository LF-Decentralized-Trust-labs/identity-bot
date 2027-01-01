# @identity-agent/login-verify

Login challenge creation and assertion verification for relying parties (Node/TypeScript).

A relying party signs people in through its organisation's own Identity Agent,
which holds the site's sign-in identity and its key, serves the site's key log
so people's Identity Agents can check the site, and checks each person's key
log. There is no path that verifies with one Ed25519 check against a key read
from a `did.json`: that cannot bind a key to its identifier.

**What works today.** A website signs people in through its organisation
Identity Agent's own routes: it asks for a challenge (`POST /api/login/challenge`,
or the widget route `POST /api/login/session/{asset_id}`), shows the person the
pointer, and on its server confirms the result with `confirmLoginSession` from
`@identity-agent/login-web`. The person's assertion reaches the Identity Agent's
`/api/login/callback`, which does every check.

**What does not work yet.** `IdentityAgentVerifier` signs challenges with a site
key the caller holds. A real site's key stays inside its organisation Identity
Agent and is never exported, so this class cannot serve a real site until it can
ask that Identity Agent to sign; up-to-date Identity Agents refuse every
challenge it signs today. `verifyLoginAssertion` with `keyFromIdentityAgent`
does work for checking an assertion:

```ts
import { verifyLoginAssertion, keyFromIdentityAgent } from "@identity-agent/login-verify";

const result = await verifyLoginAssertion(assertion, {
  expectedAudience: "https://your-site.example",
  expectedNonce: nonceYouIssued,
  challengeExpiry: expiryOfThatChallenge,
  expectedSiteAid: yourSitesIdentifier,
  // Checks the key log the assertion carries, by asking your organisation's
  // Identity Agent (over https).
  resolveKey: keyFromIdentityAgent("https://your-organisations-identity-agent.example"),
});
```

An assertion is spent once it is accepted. `IdentityAgentVerifier` remembers the
assertions it has accepted (`consumedAssertions`, a store for the process by
default) and refuses a second presentation with "assertion already used". Pass
`consume: inMemoryConsumedNonces()` to `verifyLoginAssertion` to get the same
there. The default store lives in one process and is lost on restart, so an
assertion spent there is good again after a restart and on every other instance.
A site that restarts or runs more than one process passes a store they share:

```ts
import { fileConsumedNonces } from "@identity-agent/login-verify/consumed-in-files";
const verifier = new IdentityAgentVerifier({ /* ... */ consumedAssertions: fileConsumedNonces("/var/lib/site/spent") });
```

`fileConsumedNonces` keeps one small file per accepted assertion in a directory
(a shared volume for several instances; the filesystem lets only one of two
simultaneous claims win) and sweeps files past their keep-until time. Any store
with `claim(key, keepUntilMs?)` (false for a key it has seen) and optional
`release(key)` works; on Redis `claim` is `SET key 1 NX PXAT keepUntilMs`. A
store that throws, or the default one when it holds 100,000 live entries, makes
the verifier refuse the sign-in ("replay store unavailable"): an assertion that
cannot be recorded is never accepted.

An assertion is read by the Identity Agent core's rules, so the two accept
exactly the same ones. A repeated key, and a whole number written as `1.0`,
can only be seen in the text, which `JSON.parse` discards: where you receive an
assertion as text, read it with `readAssertion(text)` before verifying it.
`mountIdentityAgentLoginRoutes` does this for its callback, and mounts on an
app, a `Router` or a sub-app. What else to mount depends on your body parsers:

- **No body parser of your own**, or only ones mounted after these routes:
  nothing. The callback reads its own body.
- **A body parser mounted before these routes**, anywhere above them
  (including a parent app's): mount `identityAgentCallbackBody()` before it,

  ```ts
  app.use(identityAgentCallbackBody());
  app.use(express.json());
  mountIdentityAgentLoginRoutes(app, verifier);
  ```

  Where the routes sit under a prefix, name the callback's full path:
  `identityAgentCallbackBody({ path: "/login/auth/ia/callback" })`. It reads
  only a POST to exactly that path, matched as Express matches routes (case
  and a trailing slash ignored unless you pass `caseSensitive` or `strict`),
  and answers a body over 1 MiB with 413.

  Or give every parser that could read the callback `keepLoginRawBody` as its
  `verify` option: `app.use(express.json({ verify: keepLoginRawBody }))`.

Without one of these, a parser has already read the assertion by the time the
callback runs, and the callback refuses it with a message naming both. The
session route reads its options whatever parsers you have.

A site that requires a score (`requestScore: { min_score: 50, required: true }`)
is refused a sign-in whose score was not measured or is lower, with the reason
("this site requires a score of at least 50, and none was measured"). An
Identity Agent that has measured none sends such a site no sign-in at all, and
tells the person why. Without `required` the sign-in is accepted and the site
reads `customData.score_attestation` itself.

Set the required score on your server, with `createChallenge({ requestScore })`,
or as `requestedScore` for `verifyLoginAssertion`. Check who measured it
(`issuer`) and when (`score_as_of`). `IdentityAgentVerifier` holds each answer
to what the challenge it made required. Where another process, or one started
since, checks the answer, give `verifyAssertion` the same request as
`requestedScore`, as you give it to `verifyLoginAssertion` and
`checkSignInInPage`.

An answer that comes more than 30 seconds after its challenge ended is refused
("this sign-in has expired"). Give the challenge's `expiry` as `challengeExpiry`,
as above. The challenge is the JSON at the `qr_url` (or `relay_or_qr_url`) your
Identity Agent answers with; read its `nonce` and `expiry` on your server. The nonce
of a challenge your Identity Agent made does not say when it ends, so without
`challengeExpiry` a late answer to it is accepted. A nonce from `createChallenge`
does say (five minutes, or `challengeTtlSeconds`), and is held to it in any
process and after a restart. The default session store forgets a sign-in,
answered or not, once another one starts more than ten minutes after its
challenge ended: keep the session you give the person in a store of your own.

`maxSkewSeconds` is a whole number of seconds: left out (undefined), zero or
less means the default of 300, more than 3600 is narrowed to 3600, and
anything else, `null` included, is refused.

`generateDevSiteIdentity` is for development only. It makes an identifier with
no key log behind it, so an up-to-date Identity Agent refuses every challenge it
signs.
