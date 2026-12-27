# ADR-045 — Every asset gets an identity and a grant, and every grant comes from one schema template

**Status:** Accepted
**Date:** 2026-10-20
**Amended:** 2026-11-02 — An app is a kind of asset, with a grant and a body of its own (see §Amendment 1)
**Amended:** 2026-11-04 — A machine key's short code is 80 bits, not about 41 (see §Amendment 2)
**Amended:** 2026-11-04 — An AI agent's body may sign the request for an AI agent it creates; version 1.2.0 of the AI Agent Grant (see §Amendment 3)
**Amended:** 2026-11-05 — The six other built-in credential schemas get real identifiers (see §Amendment 4)
**Amended:** 2026-11-08 — Where the key is on another device nothing is stored for it unsigned (see §Consequences)
**Amended:** 2026-12-24 — A grant or body is issued by one path only, and one that its registry's log does not show as issued is not taken for one (see §Amendment 5)
**Amended:** 2026-12-26 — A request to borrow a machine may leave its end to the Identity Agent (rule 4 of the verifier's rule)
**Relates to:** ADR-032 (An identity can name who owns it, from its first event), ADR-042 (How an agent is reached, and who may manage it), ADR-044 (An authorized controller does the app's work)

## Context

An identity owns things that act for it: AI agents, websites, devices, services. Each is an
**asset**, and each gets a delegated identifier anchored in the owner's key log. That
answers *whose it is*.

It does not answer *what it may do*. For AI agents that was answered by a capability
grant: an ACDC the owner issued to the AI agent. Three things made that grant prove less
than it appeared to:

- **Its schema identifier was a placeholder string**, not the digest of a schema. A
  credential names its schema by digest so a verifier can fetch the document and confirm
  what the credential claims. A placeholder confirms nothing.
- **Verification could not pass on the engine that ships.** It required check results by
  names only an earlier engine reported, so every AI agent holding a grant was denied.
- **The owner's own events were unsigned.** Approving an AI agent, opening a registry and
  issuing a grant each append an interaction to the owner's key log. They were stored
  without a signature, so the published log could not be verified by anybody else, and
  neither could anything anchored in it.

Every other kind of asset will need the same thing. Without a common shape, each kind would
grow its own grant format and its own verification path.

## Decision

### Every asset has two things, kept separate

- **Its identity:** a delegated identifier anchored in the owner's key log. Being delegated
  never implies permission.
- **Its grant:** a credential the owner issues to that identifier, from the owner's registry.
  Revoking it is an event in the registry's log that anyone can check.

Authority lives only in the grant. It can be narrowed, widened, lapsed or withdrawn without
touching the identity.

### Every grant schema is built from one template

A schema describes the whole ACDC: version, identifier, issuer, registry, schema and
attributes. The attribute block may also appear compacted to its own identifier. Nothing
undeclared is accepted. Every grant's attribute block carries the same shared attributes,
in the same order:

| Attribute | Meaning |
|---|---|
| `d` | the attribute block's identifier |
| `u` | a salt, when the attributes are issued private; optional |
| `i` | the asset's identifier: the holder |
| `dt` | when the grant was issued |
| `asset_type` | the kind of asset, fixed per schema, so the kind is readable from the credential |
| `name` | the asset's name when the grant was issued |
| `valid_until` | when the grant lapses (date and time); absent, it holds until revoked |

The credential itself may also carry a top-level `u`. A salt matters because a grant's
attributes come from a small, guessable set: one fixed asset type and a few capability ids.
A compacted block without a salt could be recovered from its digest by trying them.

Each kind adds only its own attributes. The identifier of each schema is the Blake3-256
digest computed by the KERI library, never written by hand. Only the document's top-level
identifier is computed this way. The attribute block carries no identifier of its own,
because the library does not compute nested ones and a hand-written one would be a
placeholder again.

A change to a schema is a new schema with a new identifier. A schema that is replaced stays
served, so grants issued under it can still be checked.

### The AI agent grant adds only what the gateway enforces

- **`capabilities`:** the full list of what the AI agent may invoke.
- **`resource_constraints`:** per capability, per argument, the values it may use. Each
  constraint must name a capability the grant gives, and must list at least one value. An
  empty list reads as "nothing allowed", but the gateway treats it as "no limit".

It deliberately carries nothing else:

- **No role, prompt or model.** They configure the AI agent and are not authority. Changing
  one must not require a new grant.
- **No permission to delegate onward.** An AI agent may create AI agents only through
  `agent.create`, whose limits are `resource_constraints` on that capability, so no field
  of its own says whether it may (see Amendment 3).
- **No messaging recipients or conversation limits yet.** They arrive with AI agent
  messaging, as a new version of the schema. A field nothing enforces reads as a guarantee
  the software does not give.

**Known limit.** Capability ids name definitions in the issuing Identity Agent's capability
registry. The grant does not pin which version of each definition it meant. So a definition
changed after issue changes what the grant allows, and a third party cannot read a
capability's meaning from the grant alone.

### Issuing

- Attributes are checked against the schema before issuing.
- A grant is issued only into a registry. A grant that cannot be withdrawn is not one this
  software issues.
- **A grant is re-issued before anything else changes.** If it cannot be issued, the AI
  agent's record and token keep what they had. The grant it replaces is revoked. If that
  revocation cannot be written to the registry, the old grant is still marked unusable
  locally.
- Constraints and lapse are kept on the asset and carried into every re-issued grant
  unless they are explicitly replaced. A grant re-issued without them would be a wider
  grant.
- Changes to one AI agent's grant happen one at a time.

### Verifying

A grant counts only if all of these hold:

- the credential is intact
- its schema is accepted
- its holder is the AI agent
- **its issuer is the AI agent's delegator.** Anybody can issue a credential naming an AI
  agent's identifier.
- the issuer's stored, signed key log verifies, **up to and including the event that issued
  it**, and that event's seal names this grant's issuance. Events written later say nothing
  about whether it was issued.
- it is not revoked
- its `valid_until` has not passed. Lapse is a rule of this schema; a generic ACDC verifier
  does not apply it.

The token's own scopes cap the result: if the two ever disagree, the narrower stands. Where
grants can be issued, an AI agent with no usable grant has no authority. Its stored ceiling
is used only by a build with no KERI engine.

### Signing

- **An identity that holds its own key signs every event it writes into its own log.** An
  organisation holds its own key (ADR-032), so its approvals, registry and grants verify
  from the published log alone.
- A signature the caller made over the event's bytes is kept as given.
- An asset whose key this Identity Agent derived publishes its log with its own signature.
  Before signing or publishing, the log found under the asset's name must belong to the
  asset. The KERI engine refuses to hold a second identity under a name that already holds
  one.
- Grant schemas are served at `/public/schemas/{said}`, exactly as their identifiers were
  computed over. Only schemas whose document digests to their identifier are served.

### Who authorised it (amended 2026-10-22)

*Amended 2026-11-04 (Amendment 3): a request may also be signed by an AI agent's body, for
an AI agent it creates, and the AI Agent Grant is issued at 1.2.0 to admit it. Rules 1 to 7
below hold for it as stated, with the signer and the grant they rest on changed as
Amendment 3 says.*

Version 1.1.0 of the template lets a credential name the credentials it rests on, in an
edges block, and carry the `request` that authorised it exactly as it was signed: whether a
machine or the identity's own key signed it, the signer, the exact string, the signature,
and `asked`: what the body asked for, and nothing else of it (the name, capabilities,
resource constraints and a nonce, if given). The body itself is not in the credential,
which anybody can fetch: a body can carry a system prompt, a model's address or the name of
a stored key. It is kept with the Identity Agent's record and goes in its export, and its
digest is in the signed string. `about` records what the request
named as the thing it acts on: the AI agent whose grant changes, or the machine being
approved as its body. The AI Agent Grant and AI Agent Body are issued at 1.1.0. A request a
machine made carries an edge `authorised_by` to that machine's Controller Grant (ADR-044).
One made on the device that holds the identity's key, without a signature, carries no
request: the issuer is the authority, and a verifier reports that rather than a check.

**The verifier's rule** (the open `authorisation.Check`, applied by the Identity Agent to
everything it issues and by anyone to an exported record):

1. The credential verifies against its own identifier, so nothing in it changed.
2. The string names the signer, and the signature over it verifies: for a machine, against
   the key its Controller Grant names; for the identity, against the key its own key log
   named.
3. For a machine: the edge names exactly the Controller Grant given, which is a Controller
   Grant, held by the signer, and issued by the credential's own issuer.
4. What was issued is what was asked: the same capabilities and limits, the same AI agent
   (by `about` or, when it is being created, by name), the same machine. A machine's grant
   ends when the request asked, to the whole second. A request to borrow (grade `scoped`) that
   names no end leaves it to the Identity Agent, which must give one, at most 30 days from
   the request, with the clock difference of rule 6 (amended 2026-12-26).
5. Given the body, its digest is the one the string carries, and `asked` is exactly what
   the body asked for. Without the body the check stops there and says so: it never reports
   a credential's link to its request as shown when it was not.
6. The request was made after the machine was granted, before its grant lapsed, and within
   five minutes of clock difference either side of the credential's issue. Given the
   issuer's key log and the credential's own log, the grant's revocation is ordered against
   the credential's issue by where each is anchored in that key log, not by the times they
   state; without them, by the time its transaction log states. `Check` does not validate
   the issuer's key log: a verifier must validate it, its signatures and its witnesses'
   receipts, before passing it, or the order it shows proves nothing.
7. One request authorises one credential. The Identity Agent refuses to issue a second on a
   request it has used; a verifier holding several credentials refuses any two carrying the
   same request (`authorisation.RequestDigest`).

The credential the Identity Agent issues for a new AI agent is issued to the identifier it
minted for it, so the identity's own anchored issuance is what ties the request to that one
AI agent; rule 7 keeps the request from being used for a second.

**What a verifier must add** to `authorisation.Check` when checking an exported record
rather than inside the Identity Agent: validate the issuer's key log and pass it, with the
credential's and the grant's own logs, so ordering is by anchoring; take each body from the
export and pass it, so rule 5 is shown; and apply rule 7 across everything it holds.

**A machine's own grant.** A Controller Grant issued on the owner's signed request carries
it like any other: the request must be `POST /api/controllers`, naming the machine the
credential is issued to, with the same key, label and grade, the signer it named, if it
named one, and an end that rule 4 allows. A machine or AI agent that existed before grants is given one
only this way, on the owner's request (ADR-044); nothing issues one from what is on disk.

**What the device holding the key checks before it signs**
(`authorisation.WhatSigningGrants`, run by that device's own core at `POST /api/signing-
requests/check`, and called from the apps through `agent_client`'s
`CheckingWhatYouAreAskedToSign`): the credential verifies against its own identifier; the
issuance event is of that credential, in its registry; the interaction is a well-formed
event of the credential's issuer whose one seal anchors exactly that issuance; and the
interaction extends the identity's key log as the device holds it. What is shown is read
from the credential: its kind, whom it grants, the machine's key and its fingerprint
(`authorisation.KeyFingerprint`, the code the owner compares, see Amendment 2), grade, signer, end,
capabilities and limits, never text the asking Identity Agent wrote. A registry's
inception is checked the same way (`WhatSigningRegisters`).

**Checked before it is written.** The Identity Agent builds each credential, checks it
against its request, and only then appends the interaction that anchors it, so a
credential that would fail is never in the key log, issued and then withdrawn. Once
appended it is checked again with the order of events read from the key log.

**Credentials issued while a grant is pending.** Where the identity's key is on another
device, a machine's grant is recorded with its credential pending there. A credential
issued on that machine's request meanwhile carries no edge, so it fails this check until it
is reissued once the grant's credential exists. That is reported, not hidden.

Credentials issued under 1.0.0 keep their identifiers and are still served. Those issued
before this Identity Agent issued its first 1.1.0 AI Agent Grant or Body are still honoured;
any issued after are not, since one could only have been issued to avoid naming anybody.

A third kind is built from the template: the **Controller Grant**, held by a machine
authorised to act for the identity (ADR-044).

## Consequences

- A verifier holding only what was published can check an asset's whole chain: the owner's
  log, the asset's delegation, the grant, its schema and its revocation status.
- A new kind of asset needs only its own attributes. It gets the shared attributes, issuance
  rules and verification path unchanged.
- Grants issued under the placeholder identifier are not accepted. An identity whose log
  was written before its events were signed cannot have grants verified past those events,
  and must be founded again. The Identity Agent says so once at startup, naming the
  unsigned events.
- The other built-in schemas carried placeholder identifiers. They were converted the same
  way on 2026-11-05 (see Amendment 4).
- Where an identity's key lives on another device, no event is stored for it until that
  device has signed it: a grant, a registry's inception and a delegated identity's approval
  are built here, asked of that device, and appended only with its signature. *(Amended
  2026-11-08. This replaces "the events this Identity Agent writes for it are stored unsigned
  until that device signs them, so grants anchored after them cannot be verified by anybody
  else". An earlier version did that, and the events it left are discarded or signed in place,
  ADR-044 and ADR-061 section 3.)*
- Other credential schemas name their lapse `expiry_date` or `authorized_until`, as a date.
  Asset grants use `valid_until`, as a date and time, because a grant may lapse within a day.

## Amendment 1 (2026-11-02): an app is an asset, with a grant and a body

*Amended 2026-11-02. Nothing above is changed.*

Each app that runs beside an Identity Agent (the task console first) runs on its own
small machine. Like an AI agent, an app is something the identity owns and lets act for it,
so it is an asset under this ADR: it has a delegated identifier, and a grant that is its only
authority. Two more kinds are built from the template, each with only the newer version
(1.1.0, with an edge to the grant of whoever authorised it):

- **App Grant** (`asset_type` `app`), what the app may ask of the Identity Agent. It adds
  `capabilities`, the ceiling, and `resource_constraints`, exactly as the AI Agent Grant does
  and checked the same way (ADR-050). It has **no role, prompt, model, messaging recipients
  or conversation limits**: an app has no brain, no model and no conversation inbox, so there
  is nothing of those to grant, and a grant that carried them would be refused as declaring
  an attribute the schema does not have.
- **App Body** (`asset_type` `app`), that one machine key is the body of one app. Its
  attributes are those of the AI Agent Body, the same grades and the same revocation. Only the
  asset type, the title and the description differ, so that an app's body is never mistaken for
  an AI agent's, and the reverse.

A machine becomes an app's body by the contract it already uses to become an AI agent's body:
the enrolment string, the sealed request, the signed requests (ADR-046) and the approval of
its signed request by a controller or the owner (ADR-059). Nothing in that contract names a
kind of asset, only the asset's identifier, so it is unchanged; an approving request for an
app's body is checked as it is for an AI agent's. The approval is
`POST /api/mcp/agents/{id}/bodies/{machine}/approve`, mounted by the AI agents add-on
(`identity-agent-addons/aiagents`), and the body credential names that machine in `about`.
Apps share this path under its AI-agent name for now: `{id}` is the asset's identifier, and
the path says nothing of the asset's kind. A machine a provider made is approved for an app on the
provider's signed vouch exactly as for an AI agent (ADR-059).

The published schemas are `app-grant-1.1.0.schema.json` and `app-body-1.1.0.schema.json` in
`identity-agent-core/contracts/asset-grants/`, byte for byte, and the body vectors include an
enrolment for an app.

**What this does not settle.** How an app's key is held (in a virtual chip or otherwise), its
encrypted stores, a relay and sign-in are later steps and are not in this contract. The
conversation verifier still accepts only an AI agent's body and grant: an app is not a party to
a conversation.

**Closed (2026-11-02).** The core provisions an app as it does an AI agent:
`asset.Handler.ProvisionAppAsset(displayName string, capabilities []string, validUntil *time.Time,
constraints map[string]interface{}) (*Asset, error)` mints an asset of type `app` with its own
delegated identifier, and the Identity Agent issues its App Grant from the owner's registry with
`issueCapabilityGrant`, recorded as an AI Agent Grant is (and, where the key is on another device,
left for that device to sign). An app and an AI agent cannot share a name, since the engine keys
identities by it. Three seams are closed with it:

- `checkAskedFor` (`identity-agent-core/authorisation/request.go`) checks an App Grant against the
  request that asked for it, exactly as it does an AI Agent Grant (name, capabilities and limits), at the route that creates an app,
  `POST /api/hosted-apps` (mounted by the apphosting add-on), and, from 2026-11-15, at the owner's
  `PUT /api/hosted-apps/{asset}/capabilities`, which changes what an existing app's grant gives and
  is bound to the app named in its path (the grant's `about`). No other route grants an app anything.
  A request to grant an AI agent is not accepted as an app's, nor the reverse. The request to create
  an app does not name the app it creates, so nothing ties that grant to an asset beyond its name.
- `grantShown` (`identity-agent-core/authorisation/what_is_signed_is_what_is_shown.go`) shows an
  App Grant, as kind `app`, with its name, capabilities, limits and end, so a device holding the
  owner's key can be asked to sign one.
- Looking up the grants an asset holds (`GrantsHeldBy`, `FindCapabilityGrant`) covers an app's
  App Grant, so whatever revokes or removes an app can find and withdraw it. That is a different
  list from the grants a gateway admits, below.
- The edge lookup in `identity-agent-core/server/whoever_authorised_it_is_named.go` accepts the
  App Grant and App Body when it finds when this Identity Agent first issued a credential that names
  who authorised it.

These seams are still open, and each is refused rather than half-working:

- An App Grant signed on another device is kept by this Identity Agent only once an add-on
  registers the app grant kind; until then it is not taken up. No add-on registers it yet.
- **Closed (2026-11-15).** Re-issuing an app's grant while the owner's key is on another device no
  longer leaves the app with none: `PUT /api/hosted-apps/{asset}/capabilities` keeps the old grant
  until the new one is taken up, and the core then withdraws it (see the Amendment at the end).
- No route issues an App Grant or an App Body yet. `ProvisionAppAsset` and the issuance exist; no
  route in the Identity Agent calls them; the apphosting add-on's `POST /api/hosted-apps` is the
  route that will. The owner changes an existing app's capabilities at `PUT /api/hosted-apps/{asset}/capabilities` (Amendment, 2026-11-15).
- The Identity Agent's own list of grant schemas it honours as capability grants
  (`CapabilityGrantSchemaSAIDs`, read by add-ons) is unchanged, so no gateway admits an app on its App
  Grant yet (an app's back end is admitted at the core itself, on its App Body key and the App Grant it holds,
  by ADR-072 Amendment 1). Admitting an app's grant at the gateway belongs to step 3 (apps reached through the
  relay and making calls), and is decided there.

The check of a body's approval is tied to the asset the path names: the caller gives the check
a lookup from the path's `{id}` to that asset's pairwise AID and kind, and the body credential
must be held by that AID and be the AI Agent Body for an AI agent or the App Body for an app.
No lookup, or an asset it does not know, refuses.
The lookup is given the path's `{id}` and the body credential's holder. An Identity Agent that
keeps its assets answers by `{id}`. An offline verifier has only credentials, and a grant names
its asset in `about` only when the request that asked for it named one, so it answers by the
grant the holder holds: that grant gives the kind, and its `about`, where it has one, must be
the `{id}`. The check also requires the path to be the one the route mounts,
`/api/mcp/agents/{id}/bodies/{machine}/approve`.

## Amendment 2 (2026-11-04): a machine key's short code is 80 bits

`authorisation.KeyFingerprint` is the short code a person compares to confirm a machine's key.
It was eight characters of the key's Blake3 text form (QB64), in two groups, upper-cased. The
first character after the type code takes only 16 values and upper-casing merges letters, so
the code carried about 41 bits. Someone who knew a person's code could make a different key
with the same code on a GPU in hours, and the person would confirm the wrong key.

It is now the first 80 bits of the raw Blake3-256 digest (not its QB64 text), written as 16
Crockford base32 characters in four groups of four, `XXXX-XXXX-XXXX-XXXX`. Crockford has no
I, L, O or U and is case-insensitive, so nothing is lost by upper-casing or by reading a
code aloud. The domain string was `key-fingerprint/v1` and the version change means an old code
never equals a new one. A key of the machine that was compared under the old form must be
compared again.

Exactly, so that another implementation reproduces it byte for byte:

1. Take the public key as its QB64 text, with leading and trailing white space (space, tab,
   CR, LF, and the other Unicode white space Go's `strings.TrimSpace` removes) trimmed. An
   empty key has no code.
2. Hash the UTF-8 bytes of `key-fingerprint/v2` + one LF (0x0A) + that text with plain,
   unkeyed BLAKE3, 256-bit output.
3. Take the first 10 bytes of the digest (80 bits). Read them most significant bit first, in
   sixteen 5-bit groups, with no padding.
4. Write each group as a character of `0123456789ABCDEFGHJKMNPQRSTVWXYZ` (value 0 is `0`,
   value 31 is `Z`), and put a `-` after the 4th, 8th and 12th.

Vector: the key `DAtHgj5xCV3Vm-eKwnHFdu84n4e2RWGrB8-aTrzQLSBB` has the code
`M8PN-ME83-7RPK-D6FF`.

The code is derived from the key each time it is shown, with one exception: an approval
queued before this change keeps the old eight-character code in its stored one-line summary,
while its details show the new one. They differ visibly, which is safe: compare the new one.

Pinned in `identity-agent-core/authorisation/a_key_code_is_too_long_to_forge_test.go`: two
keys with their codes, and every one-bit change of a key giving a different code. There was no
published vector file for this code, so none is regenerated.

## Amendment 3 (2026-11-04): an AI agent names its creator

An AI agent whose grant holds `agent.create` may ask the Identity Agent to create another AI
agent, and to set its repositories, over its body's own signed channel
(`POST /api/agent-host/agents` and `PUT /api/agent-host/agents/{id}/github`). The grant
issued for the AI agent it created must say who authorised it, as every grant does, and here
the authority is the creating AI agent, not the owner and not a machine.

**A third kind of signer.** A credential's `request` has a `kind`: `controller` (a machine,
signed over `IA-CONTROLLER-REQ`), `owner` (the identity's own key) and now `ai_agent_body`.
The signer of an `ai_agent_body` request is the machine, the body, that holds an AI Agent
Body credential for the creator. The string it signs is the body request of ADR-046,
`IA-BODY-REQ-V3`: the Identity Agent it was for, the body, the method and target, the time,
a nonce, the digest of the request's body, then the work item, reason and session. A body's
request is accepted only at the body's own routes (`/api/agent-host/...`), and an owner's or
machine's request only at theirs: one kind of request cannot stand for the other's.

**The creator chain.** The new grant's `authorised_by` edge names the creator's AI Agent
Grant. The creator's AI Agent Body credential is given beside it. `authorisation.Check`
verifies:

1. the creator's grant verifies against its own identifier, is the one the edge names, was
   issued by the same Identity Agent as the new grant, holds `agent.create`, and is not the
   new AI agent's own;
2. the creator's body credential verifies, was issued by that Identity Agent, is for the
   same creator, and names the key that signed the request;
3. the signature over the exact string, by that key, verifies, and the string names this
   Identity Agent as the one it was for;
4. both credentials were in force when the request was made (after they were granted, before
   they lapsed) and neither was revoked before the new grant was issued, ordered as in rule 6
   above;
5. the new AI agent is no more powerful than its creator. It holds only capabilities the
   creator's grant holds, and for every argument the creator's grant limits to some values,
   the new grant limits it to some of those; a limit the creator has and the new grant leaves
   off is wider, and refused. A list of values that is empty is refused in either grant, as
   the schema refuses it. The one limit that is a number is how many conversations an AI agent
   may open in an hour (`{"agent.message.open": {"per_hour": 6}}`, ADR-047), and opening fails
   closed. So the new grant may leave the count off, which means no openings, or state one no
   higher than the creator's, and only where the creator's is a whole number from 1 to the most
   allowed; with a count, it may not name a `to` on `agent.message.send` where the creator's
   grant names none. For the same reason it may not name a `contact` on `agent.message.peer`
   where the creator's grant names none (ADR-085). Any other number is refused. Where the
   creator's grant has a `valid_until`, the new grant has one
   too, and it is no later: an AI agent cannot outlive its creator. An AI agent cannot create
   a more powerful one.

**What is not verified.** The core does not enforce any count or resource limit on how many
AI agents a creator may create, or how much they may use, even where the creator's grant
states one in `resource_constraints` on `agent.create`. That is enforced by the party that
issues the creator's grant, at the time it asks
for the new grant, and a verifier reading the credentials afterwards cannot tell whether it
did. Only the comparison in point 5 is made here.

**Version.** The AI Agent Grant is issued at 1.2.0, which admits the `ai_agent_body` request
kind. Versions 1.0.0 and 1.1.0 remain honoured as they were: a 1.1.0 grant is checked
against what was asked for, counts toward when this Identity Agent began issuing grants that
name who authorised them, and is kept under the version it was issued in. Software that does
not know 1.2.0 sees a schema it does not recognise and refuses the credential; it never
reads one as a version it does know.

Worked examples, accepted and refused, each refusal breaking one rule:
`identity-agent-core/authorisation/ai-agent-body-request-vectors.json`, checked independently
by `identity-agent-core/contracts/check_ai_agent_body_request_vectors.py`.

## Amendment 4 (2026-11-05): the other six built-in schemas get real identifiers

The Guardianship Credential, Proof of Age, Contact Attestation, Identity Attestation, School
Pickup Authorization and Employee Authorization schemas were identified by strings such as
`EGuardianship__placeholder__v1`, which are not digests, so a verifier could not fetch a
document and confirm what a credential claims. Each is now built as the asset grants are: the
whole credential described, and the identifier the Blake3-256 digest `keri.BuildSchema`
computes. Employee Authorization is now in the catalog. All six are served at
`/public/schemas/{said}` and published in `identity-agent-core/contracts/credential-schemas/`;
their identifiers are pinned in `schemas/credential_schemas_test.go`, and worked examples
(accepted and refused) are `identity-agent-core/schemas/credential-schema-vectors.json`,
checked independently by `identity-agent-core/contracts/check_credential_schema_vectors.py`.
A change to any of the six is a new schema with a new identifier.

**Credentials already issued under a placeholder are still honoured; none is issued.** A
credential's identifier is a digest over the credential, schema identifier included, so it
cannot be reissued under the new identifier by anybody but its issuer, and refusing the old
form would silently end every guardianship, attestation and employee credential issued so
far. These six carry no capability for a gateway (unlike an AI agent's grant, which the
section above refuses under a placeholder), so honouring them grants nothing a gateway
enforces. Concretely:

- Issuing under a placeholder is refused, with the identifier to use.
- A credential gate (a website's required credential schema) accepts a presented credential
  naming either form of the identifier, and verifies it trusting both. A gate set up before
  this change, and credentials issued before it, keep working; so do credentials issued
  after it, at an old gate.
- A placeholder is never served as a schema: `/public/schemas/{said}` serves only a document
  that digests to the identifier asked for. The catalog resolves a placeholder to its
  replacement by name only, so an old credential can still be labelled.

**Fetching a schema checks it.** A schema fetched from a URL or a registry is cached, and
served from the cache, only under the identifier it digests to (`keri.VerifySchema`). One
that does not digest to the identifier asked for, or to its own `$id`, is refused. Otherwise a
server could answer a request for one schema with a widened one that accepts a forgery.

A credential's attribute block here is declared with `additionalProperties: false`, as the
grants' is. The issue form offers only declared attributes, and a test holds each form to its
schema.

**Amendment (2026-11-15): the owner changes what an existing app's grant gives.** `PUT
/api/hosted-apps/{asset}/capabilities` (the apphosting add-on) issues the App Grant again with the
capabilities the owner asks for, as `PUT /api/mcp/agents/{id}/capabilities` does for an AI agent, and the
grant it replaces is withdrawn once the new one stands. Where the owner's key is on another device, that
device is shown the new grant and signs it: the app keeps the grant it has until then, and when the
device's signature comes back the core withdraws the grant it replaces (asking the device to sign that
withdrawal too), for an App Grant or an AI Agent Grant alike. The add-on holds the change asked of the
device and holds the grant that comes back to it, so a grant that is not that change is not kept.
Nothing else above is changed.

## Amendment 5 (2026-12-24): one path issues a grant or a body, and one its registry's log does not show is not taken for one

**Relates to:** ADR-050 Amendment 9 (who may have a credential of each schema issued).

**One path issues them.** §Issuing says that a grant is issued only into a registry. The routes that issue a
credential of any schema (`POST /api/credential/issue`, `/prepare` and `/record`) name no registry and carry
no request, so they issue, build and record no credential of a schema built from the template, for the owner
either. Such a credential is issued where an asset is granted or its machine approved
(`issueAssetCredential`), which checks who asked and names them. A schema says nothing of this itself: built
from the template, it is closed on those routes.

**A record is not taken for a grant or a body by itself.** One of an AI agent or an app is in force only where
the logs kept here show it issued and not withdrawn (`whatTheLogsShow`):

- the record holds the credential its identifier commits to, from the issuer, to the holder, of the schema and
  in the registry that the record names;
- that registry's log holds its issuing, and the issuer's key log anchors that event. The key log is judged as
  anybody it is shown to judges it, with its signatures;
- neither log holds its withdrawal.

An earlier version let a computer store the record of a grant or a body, naming any registry. Such a record gives
nothing now, wherever it came from: an earlier version, a restore or a merge. A credential only the owner has
issued follows the same rule by the key log alone (ADR-050 Amendment 9). Whoever asks which grant or body
is in force passes over it (`isInForce`), so it does not take the place of the one that counts either. Whoever
asks what there is to withdraw still finds it, and a new grant withdraws it with the one it replaces.

**A request normally reads no log.** Every grant and body is looked at when the server starts and once a
restore is live, with each key log read once, and what was found is kept in memory. A record written or changed
since is looked at when it is first asked about, so no way of writing one goes round this; a list of many reads
each key log once. An event kept in a credential's log, or taken out of a key log, ends what was found. Nothing
is written in a record, but that one a log shows withdrawn is recorded as revoked, and one whose withdrawal is
still asked of the device that holds the key is recorded as withdrawing, which is never in force.

**A log that cannot be read is not one that shows nothing.** While the registry's log cannot be read, or the
key log does not hold together as far as the event that would anchor the issuing, the grant or body is not in
force: its record alone would be all there is to go by. Its owner is told that, and not that it was never
issued, when it is found, at a start or while running. Nothing is written in its record, the log is read again a
minute later at the earliest, and it is in force again once the log can be read. What a key log anchors before a
damaged event is not affected.

**A log damaged for good does not mend by itself**, and what the owner reads says what to do. Where a
credential's own log is damaged, granting again is enough. Where the key log is, setting the Identity Agent up
again from a backup made before the damage brings back what that backup holds, and what was given after it is
given again. Until then nothing more is issued from this identity's own key log: it would be anchored after the
damage, where nobody could check it. Whoever asks is refused, with that reason and what to do
(`itsKeyLogHolds`). A credential to a contact is issued from this identity's identifier with them, whose log
is another.

**Two kinds of damage are not for a backup to mend**, since a restore would lose what came after it, and
whoever asks reads what to do:

- events an earlier version wrote without the key, where the key is on another device, are discarded
  (`POST /api/key-log/unsigned-events/discard`), and what they anchored is given again;
- an earlier version did not keep the event of a guardianship it made, so its number is missing. That event can
  be put back, but this version cannot do it yet.

A missing number can also be another event that was lost, and then only a backup made before it helps. The two
are not told apart here, so whoever asks reads both: no backup is restored for this where a guardianship was made
with an earlier version, and where none was, the Identity Agent is set up again from a backup made before that
event.

**An event made for a request to issue is kept with the signature the engine checked over its bytes**
(`interactAndKeep`), so no such request can leave the key log with an event that does not verify. A signature sent with a request is
ignored: nobody can have made it over an event that does not exist yet.

**A grant that rests on another follows the same rule.** One that an AI agent asked for is issued only where
the logs show its creator's grant and body, as the check of a request already has it, and is itself looked at
like every other.

**A Controller Grant is not passed over.** What lets a computer in is its row in the list of computers the
owner authorized, which only authorizing it makes, and what it may authorize rests on its grant's log in the
registry. A Controller Grant alone lets no computer in, so passing over one would only shut out a computer
the owner did authorize.

**One that names no registry in its own contents is not verified.** `POST /api/credential/verify`, the check of
a chain and a sign-in answer that a credential of the template, of any kind and from any issuer, is not
verified where its contents name no registry, and say so (`verifyCredentialHere`).

**A record gets its registry's name back where two things show it.** The path above has issued every
credential of these schemas into a registry since each schema was introduced (2026-10-20 for an AI agent's
grant and body, 2026-10-22 for a Controller Grant, 2026-11-02 for an app's grant and body), so the contents
of each name it. A record that stands and names no registry names it again where the credential's own
contents name it and that registry's log, kept here, holds its issuing (`SettleCredentials`). A record that is
withdrawn, or whose status is not known, does not come into force by this, nor does one whose withdrawal a log
holds or was asked for, or in whose place another stands. A registry that the contents alone name gives
nothing.

**The owner is told.** For each grant or body that is then passed over and not withdrawn, Activity says once
which it is, by the name it was given, whether its record names no registry or the registry's log does not show
that it was issued, and what to do: check whether they gave it and, if it is still wanted, grant it again or, for
a body, approve its machine again. Its record is kept. This is done at a start, and once a restore is live.

**The owner can look through what there is.** `GET /api/grants/to-look-through`, for the owner alone,
changes nothing and answers in four parts: every credential of the template whose record names no registry,
of which nobody can tell who asked; every grant or body whose record names a registry and that no log shows as
issued, and every credential only the owner has issued whose record says it stands and that no log shows; every grant of an AI agent or an app that carries a controller's request;
and every grant that carries the request of the AI agent that created its holder. The last two say what each
gives and who asked, and are sorted by what they give. Everything else of the template is
counted by what it is, a request of a kind the core does not know among them, so nothing is left out unsaid.

**Limits.**

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| A grant issued before a registry's log was kept here (2026-10-22) is not in force. | Accepted by design | No: nothing kept here shows that it was issued, and its owner is told which one and what to do. | The owner grants it again. | none needed |
| A grant or body whose logs cannot be read is not in force until they can be. | Accepted by design | No: it takes away and gives nothing, and its owner is told. | None, because the record alone does not show that it was issued. | none needed |
| Where the key log is damaged for good, nothing more is issued from this identity's own key log until it is set up again from an earlier backup. | Accepted by design | No: what was issued would not count, and whoever asks is told what to do. | None here: a lost event cannot be made up. | none needed |
| Where an earlier version made a guardianship and issued something afterwards, the event that anchors the guardianship was not kept, so the key log has a gap there and counts as damaged. | Not built yet | Partly: for an identity with such a guardianship, grants issued after it stop counting and nothing more is issued. Whoever asks reads not to restore a backup for it, and that this version cannot put the event back yet. | Make the event again from the guardianship's record, where the next event's digest shows that it is the same. | tracked |
| A grant that waits for the device that holds the key is not on the owner's list. | Accepted by design | No: it is not issued yet, and that device shows it before it signs. | None, because it appears once it is issued. | none needed |
| The owner's list has a route and no screen. | Not built yet | No: the owner can read it at the route. | A screen. | tracked |
| For a grant or body whose record names no registry nobody can tell who asked for it. | Outside our control | No: it is not in force, and the list shows it. | None, because nothing recorded it. | none needed |
