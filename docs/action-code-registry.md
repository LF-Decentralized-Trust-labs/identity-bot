# The Identity Agent Action Code Registry

**Status:** Active · v1.0 · **Steward:** Grape ID (initial) · **License intent:** Open (this registry + the framework are open source; implementations may be open or proprietary)

*Formalizes the actions system decided in [ADR-017](adr/017-share-actions-system.md): this is the canonical, living registry of action codes + their schemas.*

> **Data vs. spec.** The **canonical registry is machine-readable data**:
> [`identity-agent-core/actions/registry.json`](../identity-agent-core/actions/registry.json),
> validated by
> [`registry.schema.json`](../identity-agent-core/actions/registry.schema.json).
> That JSON is the single source of truth — it seeds `identity.db` and is imported
> by any Identity Agent (see ADR-017). **This document is the *spec*** — it explains
> how the registry works, its governance, and how to propose codes; it does not hold
> the data. §10 below is a human-readable rendering of `registry.json`, which is
> authoritative if the two ever differ.

---

## 1. Why this exists

Identity Agents talk to each other by scanning a small pointer (a QR code or a
link) that resolves to a signed **Ask** — a request to *do something*: sign in,
add a contact, become an employee, present a credential, pay, co-sign a document.

For any two agents — built by anyone — to understand each other, they must agree
on **what each request means and what data it carries.** They do **not** need to
agree on *how* each agent fulfils it.

Every action has an **Identity Agent on each side** — and the registry is neutral
to *who* those parties are. A side may be a person or an organization, and the
pairing can be **individual↔individual** (paying a friend — no organization
involved anywhere), **individual↔org**, **org↔org**, or **one-to-many /
many-to-one**. This is an *agent-to-agent* language, not an "individual vs. org"
one; the registry fixes only what each action *means*, never who is allowed to be
on either end.

This is the same split that made the internet work:

| Layer | Internet | Identity Agent |
|---|---|---|
| **Canonical contract** | HTTP status codes, methods, MIME types (one registry, via IANA/IETF) | **Action codes + their schemas** (this registry) |
| **Free implementation** | every website handles `404` its own way | every agent fulfils an action its own way |

The **universality lives in the contract** (a number → its meaning + data shape).
The **diversity lives in the implementation.** They never conflict, because the
number→meaning binding is **canonical and collision‑free** — there is exactly one
registry, and you cannot privately redefine an assigned code.

> **This is the answer to "won't lots of implementations fragment the language?"**
> No. Anyone can build a different *implementation*; nobody can mint a conflicting
> *code*. New codes are proposed **to this one registry**, not invented in silos.

---

## 2. Terminology (and one disambiguation)

- **Ask** — a signed request an agent scans. Carries an **action code** (`t`).
- **Action code (`t`)** — an integer naming a *reusable interaction pattern*
  (e.g. `1 = login`). This document assigns and defines them.
- **Action schema** — the data an Ask of a given code carries + the outcome contract.
- **Identity Agent** — software that scans an Ask and acts on it under the Identity
  Agent Protocol (Grape ID or otherwise). Always "Identity Agent," never bare
  "Agent" — to avoid confusion with *AI* agents. Software that doesn't follow this
  protocol simply isn't an Identity Agent in this document.
- **Governance** — here means the **stewardship process for this registry**: how
  codes are proposed, reviewed, assigned, and versioned. It is a *standards*
  process (think IANA/IETF), **not** the Grape ID *Governance Gateway* product
  feature (an org's internal approval/consent surface). Different things; the name
  collision is noted so we keep them separate.

---

## 3. The Ask envelope (the protocol layer — open)

Every Ask is JSON with a common envelope. A conforming Identity Agent reads `t`, looks it
up in the registry, and dispatches:

```jsonc
{
  "v": "ASK1",            // envelope version
  "t": 1,                 // ACTION CODE — the registry key
  "signer_oobi": "...",   // how to resolve the minting party's key (KERI OOBI)
  "sig": "0B...",         // signature over the canonical Ask by the minter
  // ...action-specific fields defined by the code's schema...
}
```

An object in an Ask gives each key once: an Ask that gives a key twice, or two keys that
differ only in case, is refused before anything reads it.

The scan pipeline (open, in the framework) is two calls:

1. **decode** — fetch the Ask, verify `sig` against the signer's KEL, read `t`,
   and return a **Preview** (a human-facing "here's what's being asked").
2. **execute** — after the user approves, or at once where the Preview says
   `no_approval`, run the action.

A conforming Identity Agent implements a small handler per code:

```
Action() string                      // the code's canonical name
Preview(ctx) -> GenericPreview        // what the user is shown before deciding
Execute(ctx, decision) -> result      // what happens on approval
```

`GenericPreview` (the universal preview contract):

```jsonc
{
  "t": 1, "action": "login",
  "title": "Sign in",
  "subtitle": "Sign in to Acme Corp",
  "counterparty": "E...AID",
  "details": [ { "label": "Website", "value": "acme.com" } ],
  "warning": "optional caution string",
  "tier_options": ["general","trusted","professional"],  // optional escalation
  "default_tier": "general",
  "no_approval": true                  // optional: nothing for the person to decide; execute at once
}
```

> Because the **envelope + pipeline + preview contract are open**, any agent can
> read *any* registered action and render a sane consent screen — even for a code
> whose rich implementation it doesn't have.

---

## 4. What an action code entry looks like (the registry schema)

Each registered code is one entry with these fields:

| Field | Meaning |
|---|---|
| `code` | the integer `t` (canonical, immutable once assigned) |
| `name` | short canonical name (`login`, `add_contact`, …) |
| `summary` | one line: the interaction pattern |
| `request_schema` | the action-specific fields the Ask carries (names, types, required) |
| `preview_contract` | what a compliant Preview must convey (title/subtitle/details) |
| `outcome` | what a compliant Execute achieves (the effect, not the code) |
| `tiers` | optional escalation levels the action supports (if any) |
| `who_mints` | which party creates this Ask (RP website, a peer, an org, …) |
| `status` | `active` · `reserved` · `deprecated` |
| `version` | schema revision (additive changes bump minor; see §7) |

An entry defines the **contract**, never the code that fulfils it. A reference
implementation MAY be linked, but is not required for a code to be canonical.

---

## 4a. Canonical schema *values* — closed enums vs. open fields

**The `t` code alone is not enough.** For agents to truly interoperate, the
*schema* a code carries must be canonical too — including, critically, the
**allowed values of interoperability-bearing fields.** This is the difference
between a shared language and chaos.

Your example makes the point: if `add_contact` let each implementer invent its
own relationship label — one says `professional`, another `coworker`, another
`employee` — no agent could reliably interpret another's contact. So the registry
classifies every schema field as one of two kinds:

- **Closed enum (canonical):** a fixed, registry-defined set of allowed values.
  Interop depends on it, so **all agents MUST use exactly these values on the
  wire.** Example — `add_contact.tier` ∈ `{ general, trusted, professional }`.
  You cannot invent `coworker`; you *propose* it to the registry (§6), and if
  accepted it becomes canonical for everyone. **This is the anti-chaos guarantee.**
- **Open field (free-form):** display/informational data with no interop meaning
  — a person's name, a free-text job title, a note. Any value is fine because no
  other agent branches on it.

**Wire value vs. display label.** The *canonical value* is what travels on the
wire (`professional`); the *label a UI shows* may be localized or rebranded
("Work contact", in another language) — presentation is free, the value is fixed.
So we get one universal vocabulary **and** flexible presentation, with no ambiguity.

Each registry entry therefore marks, per field: **kind** (closed-enum / open),
and for closed enums, the **canonical value set**. New enum values are added the
same way new codes are — proposed to the one registry, never minted privately.
That is exactly what prevents the fragmentation you flagged.

## 5. Reserved number ranges

| Range | Purpose | Assignment |
|---|---|---|
| `1 – 999` | **Core universal actions** — patterns most agents will support | By registry review (steward) |
| `1000 – 8999` | **Extended universal actions** — legitimate but narrower | By registry review |
| `9000 – 9999` | **Experimental / provisional** — may change or be withdrawn | Lightweight proposal |
| `≥ 100000` | **Private use** — vendor-internal, never interoperable, may collide | No registration; use at your own risk |

Private-use codes (`≥100000`) are the pressure valve: build whatever you want
privately without polluting the shared space. The moment you want *other* agents
to understand it, you promote it into the shared range via a proposal.

---

## 6. How to propose a new action code

Proposing is **permissionless**; *assignment* is canonical (one registry).

1. **Open a proposal** (an issue/PR against this registry) containing a filled-in
   registry entry (§4): name, summary, `request_schema`, `preview_contract`,
   `outcome`, and the motivating use case.
2. **Review** by the steward + open comment. Criteria (§8) checked:
   is it a *reusable* pattern? distinct from an existing code? clearly specified?
3. **Provisional assignment** in `9000–9999` for real-world trial (optional).
4. **Assignment** of a stable core/extended code once the schema is proven and
   at least one interoperable implementation exists.
5. **Publication** — the entry becomes canonical; the code is now immutable.

There is no gatekeeping on *who may propose*. There is a single authority on
*what a code means*, which is the whole point.

---

## 7. Versioning & compatibility

- **Codes are immutable.** `t=3` means `add_employee` forever.
- **Schemas evolve additively.** New optional fields are a minor bump; agents
  ignore unknown fields. Removing/retyping a field requires a **new code**.
- **Deprecation, not deletion.** A retired pattern is marked `deprecated` and its
  number is never reused.
- **Unknown codes degrade gracefully.** An Identity Agent that meets a code it doesn't
  implement still shows the generic Preview and can decline safely.

---

## 8. What qualifies as an action code

A pattern earns a shared code when it is:

- **Reusable** — multiple independent parties would issue or receive it (login,
  add contact, add employee, present credential, request payment, co-sign).
- **Interaction-shaped** — a request one agent makes that another fulfils by a
  consent → action, not an internal implementation detail.
- **Specifiable** — its data and outcome can be written down unambiguously.
- **Distinct** — not already covered by an existing code with optional fields.

Bespoke, single-party logic does **not** need a shared code — it lives in the
private-use range or inside an implementation.

---

## 9. Governance & stewardship

- **Initial steward: Grape ID**, as the party bringing the standard forward —
  the same way early internet standards had initial stewards before broadening.
- **Path to broadening:** as adoption grows, stewardship moves toward a neutral
  body / working group so no single vendor owns the shared language. The registry
  and framework are open source specifically to make this possible.
- **The steward's only power** is over the **number→meaning binding** (assignment,
  schema review, deprecation). The steward has **no power** over how anyone
  *implements* a code, and cannot revoke a published code.

---

## 10. The registered codes (human rendering of `registry.json`)

*Canonical data: [`identity-agent-core/actions/registry.json`](../identity-agent-core/actions/registry.json). Integer `code` (t) is the canonical wire identifier; `key` is the stable string handle (used as `?action=` in OOBI URLs and as `share_actions.action_key`).*

### `t = 1` · `login`
- **Summary:** authenticate to a relying party (website/app/device) with a pairwise identity.
- **Who mints:** the relying party (website).
- **Request schema (ChallengeBundle):** `site_aid`, `site_oobi`, `audience`, `nonce`,
  `dt`, `expiry`, `requested_disclosures[]`, `requested_credentials[]`,
  `requested_score?`, `callback_url`, `session_token`, `relationship_anchor_aid?`,
  `relationship_anchor_oobi?`, `browser_key?`, `front_end?`, `rid?`, `api?`,
  `device_platform?`, `device_name?`.
- **Preview:** "Sign in to {site}" + what's being requested (data/credentials/score).
- **Outcome:** the agent presents a pairwise AID (per-RP by default; anchored to a
  chosen identity when `relationship_anchor_aid` is set), signs the challenge, and
  the RP verifies + optionally applies its access policy.
- **Notes:** `relationship_anchor_*` is a **general** mechanism — anchor the login
  relationship to a specified identity instead of a fresh per-RP one. (Grape uses
  it for employee-gated org portals, but the mechanism itself is universal.)
  `browser_key` is the RFC 7638 thumbprint (43 characters of unpadded base64url) of a
  key the sign-in's browser holds and cannot export. When present it is signed in the
  challenge, after the relationship anchor fields and before `callback_url`, and the
  assertion repeats it (ADR-066).
  `front_end` is `browser` or `installed_app` (ADR-072); `rid` is the relay identifier of the
  utility app the sign-in is for and `api` the address of its back end (ADR-072 Amendment 8),
  each signed in the challenge when present, in that order, after `browser_key` and before
  `callback_url`, and each checked by the person's Identity Agent before it keeps it (package
  `backendaddr`; the shared cases are `packages/login-verify/test-vectors/back-end-addresses.json`).
  `device_platform` and `device_name` name the device an installed app's key was proved on
  and what the installed app calls it (ADR-072 Amendment 14), signed after `api` when present,
  and only for an installed app's sign-in (`login.CheckDevice`).

### `t = 2` · `add_contact`
- **Summary:** a mutual, front-facing "we know each other" contact ceremony between two agents.
- **Who mints:** a peer agent.
- **Preview:** "Add {name} as a contact."
- **Fields:** `tier` — **closed enum** `{ general, trusted, professional }` (canonical); relationship display name — open.
- **Tiers:** `general` · `trusted` · `professional` (the relationship strength the user grants).
- **Outcome:** each side records the other as a contact at the chosen tier (distinct
  from low-level transactional KERI contacts, which are automatic and unceremonious).

### `t = 3` · `add_employee`
- **Summary:** an organization invites an individual to become an employee; the
  individual's agent presents a stable per-org pairwise identity to be enrolled.
- **Who mints:** an organization.
- **Request schema:** `org_name`, `org_aid`, `org_oobi`, `site_aid`, `site_oobi`,
  `role`, `invite_token`.
- **Authentication:** the organization signs the Ask itself: `signer_oobi` is `org_oobi`
  and names `org_aid`, and `sig` is by the key in force in that key log. An Ask that names
  no organization, one another identifier signed, or one served from anywhere but the
  address `org_oobi` is under, is refused (ADR-030, Amendment 7).
- **Preview:** "Join {org} as {role}." The name is the organization's own word, and the
  screen says so unless the person added or accepted `org_aid` as a contact under that name.
- **Outcome:** the individual derives/reuses a stable pairwise AID for the org and
  is added to the org's roster (pending → active on approval). The *code + schema
  are universal*; the roster/approval mechanics are an implementation concern.

### `t = 4` · `sign_org`
- **Summary:** an individual attests (vouches) that a real person stands behind a
  newly created organization, becoming its founding owner (the super-admin
  role). These individuals are **signers** — they sign an organization into
  existence.
- **Who mints:** an organization (during creation).
- **Request schema:** `org_name`, `org_aid`, `org_oobi`, `site_aid`, `site_oobi`,
  `invite_token`.
- **Authentication:** an Ask that names an organization is signed by it, as for
  `add_employee`, and `site_aid` and `site_oobi` equal `org_aid` and `org_oobi`. One it
  did not sign is answered only by an owner its verified key log already names. An
  invitation to found names no organization and is signed by an identifier made for that
  one use (ADR-030, Amendments 3 and 7).
- **Preview:** "Declare you're the owner of {org}." The name is treated as for `add_employee`.
- **Outcome:** the individual signs a vouch over the org's AID (stored by the org
  as proof) and is enrolled as the active owner (the super-admin role). No
  delegated inception — the org controls its own keys; the signer only attests.
- **Vouch:** a JSON payload `{"action":"sign_org","invite","name","org_aid",
  "signer_aid","v":"VOUCH1"}` and the signer's Ed25519 signature over its exact bytes
  (CESR qb64). `name` is the name the signer discloses for themselves, and `invite` the
  SHA-256 of the invite's token in lower-case hex: the organization refuses a vouch that
  names another invite, organization, identity or name (ADR-030, Amendment 7).
- **Redeem:** `POST /api/signer/invites/{invite_token}/redeem` on the organisation
  carries, besides the keys and the vouch, `owner_kel` (the signer's key log) and
  `owner_signature` (by the key that log puts in force, over the redeem's
  canonical text, which contains the invite token). A redeem that does not prove
  control of the identifier it names is refused with 403 (ADR-030, Amendment 1).
- **Verified:** a verifier shows `name` only if the signature verifies under the
  signer's *current* key (from their verified key event log; for the founder only,
  where no verified log is held, the key that also decides whether they may
  administer the agent) and `signer_aid` and
  `org_aid` match the owner and organization being shown. A vouch with no `name`,
  or whose signer has since rotated, names nobody.

### `t = 6` · `sign_statement`
- **Summary:** a utility app asks a person to sign a statement with their own
  Identity Agent's root key, after reading exactly what it says, so the utility app
  can prove the person said it. (Code 5 stays reserved as `issue`; see ADR-021.)
- **Who mints:** a relying party (a page's organisation Identity Agent, with the
  app's website asset).
- **Request schema:** `site_aid`, `site_oobi`, `signer_oobi`, `audience`, `nonce`,
  `dt`, `expiry`, `statement`, `title?`, `session_token`, `sig`. The Ask is signed
  by the site (`sig` over the canonical body, checked against the key log at
  `signer_oobi`), and the signer must be the site it names.
- **Preview:** "Sign a statement", the exact statement, and the page asking. Never
  filed under data the person shares.
- **Outcome:** the person's Identity Agent signs the envelope of
  [statement-signature.md](statement-signature.md) with the root key in force and
  posts `{signature, signer_aid, signer_oobi, kel_sn, nonce}` to the asker's
  `/api/statement/callback`. The signature is Ed25519, written as CESR `AA`;
  `kel_sn` is the sequence number of the latest establishment event.
- **Verified:** a verifier rebuilds the envelope (the asker's identifier and the
  statement) and checks the signature against the key the signer's key history
  holds at `kel_sn`, which must be at or after the latest inception or rotation.
- **Rules and vectors:** [statement-signature.md](statement-signature.md),
  `identity-agent-core/statements/testdata/vectors.json`, and ADR-080.

### `t = 7` · `bind_site` (deprecated)
- **Deprecated (2026-12-03):** under ADR-089 every site an organization runs, its own
  identifier or one it delegates, sees one identifier for the person, made from the
  organization's identifier. There are never two to join, so no Identity Agent takes
  this Ask any more and the code is never reused. ADR-082 is withdrawn.
- **Summary:** an organization asks a person to say that their identifier at one of
  the organization's sites and an identifier they already have with it are the same
  person; the person's Identity Agent signs one statement with both keys (ADR-082).
- **Who mints:** an organization.
- **Request schema:** `org_name`, `org_aid`, `org_oobi`, `site_aid`, `site_oobi`,
  `site_name`, `record_site_aid`, `record_site_oobi`, `role` (`person` or `owner`),
  `invite_token`, `signer_oobi`, `redeem_url`, `org_sig`, `expiry` (when the organization stops taking
  the statement).
- **Authentication:** `sig` is the base-layer signature of the pairwise key at
  `signer_oobi`, as for any Ask. `org_sig` is the organization's own identity key
  (current, from its key log at `org_oobi`) over the fixed `ORGASK1` form of ADR-082,
  which names `redeem_url`. An Ask the organization did not sign is refused.
- **Preview:** "Join {site} as the same person you are to {org}," saying the role,
  and that the organization will know the two are one person and that this cannot be
  undone except by leaving.
- **Outcome:** the person's Identity Agent derives its identifier for the site, signs
  the `BIND1` statement with that key and the key it already holds for
  `record_site_aid`, and sends it with both key logs to `redeem_url` and nowhere
  else. Declining signs nothing. It never makes an identifier for `record_site_aid`.
  Both sites must be the organization's own identifier or delegated by it.
- **Published:** nothing now: the statement's vectors and checker were removed with it.

### `t = 8` · `act_for_identity`
- **Summary:** a computer asks to act for an identity (ADR-041 Amendment 1). It leaves
  its signed controller offer at the Identity Agent it wants to act for
  (`POST /api/controller/requests`, public) and shows the short pointer that returns,
  `https://{agent}/i/{token}`.
- **Who mints:** the computer (a controller), held by the Identity Agent it asks.
- **Request schema:** `aid`, `public_key`, `protected_by?`, `agent_origin`,
  `timestamp`, `signature`, `expiry`, `label?`, `org_name?`.
- **Authentication:** the computer is named by its key and publishes no key log, so
  the Ask carries no `signer_oobi`. `signature` is the computer's over
  `identity-agent-controller-offer-v1`, `public_key`, `agent_origin`, `timestamp`
  (newline-separated), checked against the key `aid` names. The offer must be within
  five minutes of `timestamp`, `expiry` is required and may not be later than that, and
  the Ask must be served at `agent_origin`. `label`, `org_name` and `protected_by` are
  the computer's own word, shown as such.
- **Preview:** "Let this computer act for you", with the computer, what it says holds its
  key, the Identity Agent and when the code expires; tiers `scoped` (default) and
  `enrolled` for using it for now or keeping it.
- **Outcome:** none on the scanning side. Approving hands the checked machine back, with
  the chosen grade, for the owner's device to grant with its own signed
  `POST /api/controllers` to `agent_origin`; the grant retires the code. Declining does
  nothing.

### `t = 9` · `sign_conversation_control`
- **Summary:** an Identity Agent asks the owner its key log names (or the owner sealed at
  provisioning) to close or limit a conversation between its AI agents, signed on the
  owner's own device (ADR-077, amendment of 2026-12-13).
- **Who mints:** the Identity Agent itself, signed by its own identity key in force
  (`signer_oobi` is `agent_oobi`). Only the owner, or a controller the owner granted,
  can have one made.
- **Request schema:** `agent`, `agent_oobi`, `statement` (a person's statement complete
  but for `time` and `fingerprint`), `words?` (a `limit` only), `parties?`, `nonce`,
  `dt`, `expiry` (at most ten minutes after `dt`), `session_token`, `sig`,
  `signer_oobi`.
- **Authentication:** the device answers only an Ask served from the host of
  `agent_oobi`, which ends in `agent`, and signed by the key `agent`'s verified log puts
  in force (`signer_oobi` is `agent_oobi`). `statement.agent` is `agent` and
  `statement.nonce` is `nonce`. `statement.from` is an owner identity this device minted
  that anchors `agent`, is not given up and has no duplicity known, and
  `statement.signer` is that identity's key. The kind is `close` or `limit`; `to`,
  `in_reply_to`, the range and `audience` are empty; `fingerprint` is empty, because the
  device makes the salt. `parties` is the Identity Agent's own description and is shown
  as such.
- **Preview:** "End or change a conversation as its owner", with the Identity Agent, the
  conversation, what it does and who is in it as the Identity Agent says.
- **Outcome:** on approval the device makes a fresh salt, sets `fingerprint` (of no words
  for a `close`, of `words` for a `limit`) and `time`, signs the statement with the
  owner identity's key, and posts the statement, `salt`, `verkey` and `signature` to
  `/api/conversation-control/callback`. The Identity Agent takes it once, before
  `expiry`, if it is the statement asked field for field but its time and fingerprint,
  the fingerprint is of the words asked under that salt, it was signed within the clock
  skew by the key it obeys for that owner, and it was never used before. Declining signs
  nothing and is posted as advice.

### `t = 10` · `owner_consent`
- **Summary:** an Identity Agent asks the owner its key log names to approve, on the
  device that holds the owner's key, one owner-only request that somebody acting for the
  owner (a controller) asked for and may not make itself (ADR-094).
- **Who mints:** the Identity Agent itself, signed by its own identity key in force
  (`signer_oobi` is `agent_oobi`). Only the owner, or a controller the owner authorised,
  can have one made, and only for a route an add-on registered as an act; no route
  closed to a controller at any score (ADR-050) can be registered.
- **Request schema:** `agent`, `agent_oobi`, `signer_oobi`, `nonce`, `dt`, `expiry`
  (seven days after `dt`), `session_token`, `to` (the one owner asked), `params`
  (`act`, `name?` (the act's short name, at most 40 characters), `request`
  {`method`, `path`, `body_b64`, `body_digest`}, `precondition`
  {`state` or `none`}, `shown` (1 to 8 lines), `asked_by` {`kind`, `label?`, `aid?`},
  `key_state`), `sig`.
- **Authentication:** the device answers only an Ask served from the host of
  `agent_oobi`, which is `<base>/public/oobi/<agent>`, and signed by the key `agent`'s
  verified log puts in force. `agent` is an Identity Agent this device founded and
  recorded with a standing; the owner identity recorded for it is one this device
  minted, is not given up, has no duplicity known, anchors `agent`, and is in `to`. The
  path matches `act` segment by segment and the body is the one digested.
- **Preview:** "Approve for “{the device's own name for the organisation}”", the act's
  name where it has one, the `shown` lines word for word, who asked, and when the request
  ends.
- **Outcome:** on approval the device signs the `IA-CONSENT-V1` string (target, method,
  path, timestamp, body digest, and the digest of the exact Ask bytes;
  `identity-agent-core/contracts/owner-consent/`) with the owner identity's key and posts
  `nonce`, `owner_aid`, `timestamp` and `signature` to `/api/owner-consents/callback`.
  The Identity Agent checks it against the key its log names for that owner, the request
  it kept (which must still route to the act), its newest key state and the act's
  precondition, then runs the request it
  froze once through its own gate, as the owner's, and answers with the handler's
  result. Declining is the owner's own signed request to
  `POST /api/owner-consents/{id}/decline`.

### `t = 11` · `give_backup_key`
- **Summary:** an organisation's Identity Agent asks an owner's device for the public key
  it seals its backups to for that owner, so that owner can open them too
  (ADR-029 Amendment 17).
- **Who mints:** the Identity Agent itself, signed by its own identity key in force
  (`signer_oobi` is `agent_oobi`). Only the owner, or a controller the owner authorised,
  can have one made. Any owner may answer it.
- **Request schema:** `agent`, `agent_oobi`, `signer_oobi`, `nonce`, `dt`, `expiry` (ten
  minutes after `dt`), `session_token`, `sig`.
- **Authentication:** the device answers only an Ask served from the host of
  `agent_oobi`, and signed by the key that `agent`'s log, as its witnesses hold it, puts
  in force. That log has to name, as an owner, an owner identity this device minted, and
  that owner has to have agreed to own it: the owner identity's own log anchors `agent`,
  or a rotation in `agent`'s log that names the owner carries a signature by a key the device made for that owner.
- **Preview:** "Open this organisation's backups", with `no_approval`: nobody is asked to
  approve, and the front end goes on to execute.
- **Outcome:** the device signs a statement giving its public backup key with the owner
  key the log lists for it and posts it to `/api/owner-backup-keys`
  (`identity-agent-core/contracts/owner-backup-key/`). The Identity Agent checks it
  against its own key log, records the key as that owner's, and answers a signed receipt.
  Only a receipt for that very statement lets the device say the key is recorded.

---

## 11. What is open vs. proprietary (for implementers)

- **Open (this registry + the framework):** the Ask envelope, the scan pipeline,
  the preview contract, the **action codes and their schemas**, and any reference
  implementations contributed to the OSS core.
- **May be proprietary (an implementer's choice):** the *rich implementation* of
  either side of an action — e.g. a roster, approval flows, access policy, scoring,
  hosted services, and product UX. This holds for any party on any side; for
  example, Grape ID keeps its own organization-side execution proprietary while the
  *codes it speaks* stay open. The registry never requires an implementation to be
  open — only that whatever you build speaks the canonical codes + schemas.

A conforming Identity Agent is one that reads the open envelope, honours the registered
schemas, and renders faithful Previews. Everything past "the user approved" is
yours to build.
