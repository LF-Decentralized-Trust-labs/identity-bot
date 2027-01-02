# ADR-050 — One check for a controller's actions and an AI agent's capability calls

**Status:** Accepted
**Date:** 2026-10-26
**Amended:** 2026-11-30 — a controller may ask for a complete backup that only an owner can open (see Amendment 1)
**Amended:** 2026-11-30 — the owner-only list's recovery entry also covers abandoning a restore and setting whether a restore waits before it may be finished (see Amendment 2)
**Amended:** 2026-12-07 — asking a machine to replace an organisation's lost one is on the owner-only list (see Amendment 4)
**Amended:** 2026-12-22 — listing what waits for the owner is on the owner-only list (see Amendment 6)
**Amended:** 2026-12-26 — nobody stores a credential's record directly, so no entry of the owner-only list is about it (see Amendment 7, which replaces its text of 2026-12-24)
**Amended:** 2026-12-24 — answering a restore that waits for an owner's approval is on the owner-only list, and a check follows every route to the owner's keys (see Amendment 8)
**Amended:** 2026-12-24 — a schema says who may have its credentials issued, and making, changing and ending a guardianship, and reading the grants there are to look through, are on the owner-only list (see Amendment 9)
**Amended:** 2026-12-25 — a controller may set how long a sign-in to a utility app lasts, and each change is recorded with who made it (see Amendment 11)
**Amended:** 2026-12-26 — deleting the backups held for somebody else (`DELETE /api/backup/held/{identityAID}`) is on the owner-only list (see "backups" under Decision)
**Amended:** 2026-12-30 — a borrowed controller may end its own authorisation (see Consequences, "Removing a machine")
**Amended:** 2026-12-28 — an action can say that it needs no score, which is not the same as saying nothing (see Decision, the first question of the one check)
**Amended:** 2026-12-30 — on a person's own device, whether it is backed up and where its backups go are changed by the person there, not by a controller (see Amendment 13)
**Amends:** ADR-044 (An authorized controller does the application's work; the owner key does the root of trust)
**Relates to:** ADR-043 (A developer mode rooted in a separate trust anchor), ADR-045 (Every asset gets an identity and a grant from one schema template)

## Context

ADR-044 split a controller's authority into the root of trust, which only the
owner key may touch, and the application's work, which an authorised controller
may do. In code the split was a table of 56 routes, each either closed to a
controller or *raised* to a named authentication level (`verified` or `high`)
that the person at the controller had to reach, proven by a statement the device
holding the identity's key signed.

Nothing produces that statement yet: measuring the person, and having the key
device vouch for the result, is not built. So in practice every raised route was
closed. A controller could not create an AI agent, mint its token, issue a
credential, or change where backups go. A development build stood in for the
missing measurement, calling an unmeasured controller `verified` when nothing
outside the computer could reach it, which made development and production
authorise differently.

Separately, an AI agent's capability invocations were judged by the governance
gateway with no identity requirement at all. Two paths, two rules, for the same
question: may this person do this action.

## Decision

**A controller may do every action except an owner-only list.** The owner-only
actions are done with the owner's keys, on the device holding them, and no score
opens them to a controller. They are:

- the root of trust: rotating the identity's keys (directly, as a root rotation,
  or within a recovery), installing a root seed, holding, reading or forgetting the
  recovery phrase that recreates it, resetting, founding the identity
  (by inception or hybrid inception), preparing the messaging keys an identity
  commits to, asking who would witness a founding, and bringing new owners in;
- the identity's key log: signing an interaction event, signing for the identity
  or taking up what its key device signed, fulfilling or refusing a signing request, and
  signing arbitrary data or an event as the identity;
- recovery: verifying a recovery archive, starting, activating or cancelling a
  recovery, setting who holds a recovery and the duress policy, and agreeing to
  hold, approving or giving up a share of somebody else's recovery;
- backups: retrieving, exporting or pulling back an archive, and deleting the
  backups this machine holds for somebody else;
- who may act: inviting and redeeming signers, asking the inviting app what it
  published for an invite this Identity Agent redeemed, checking the owners an ownership
  ceremony brings in and signing its rotation with the key this device derived for the
  organisation, and adding or removing a controller;
- who the owner is: the identity record, key events, contact records and the
  routes that write them, the peer records a sealed request's sender is read
  from, the machine-owner identity, its signatures and adopting a machine, this
  computer's enclave signing, and which half this computer runs;
- what the key log is checked against and what the gateway trusts: adding a
  witness or watcher provider, and importing, enabling or deleting a capability;
- speaking as the identity to another Identity Agent by a sealed request, and
  installing software on this computer;
- what this agent's watcher tells peers and whom it believes: opting an identity
  out of, or back into, being discussed (`PUT /api/watcher/opt-out`), which
  contacts it cross-checks with (`PUT /api/watcher/peers`), setting the watchers
  it trusts and the hints it follows (`PUT /api/watcher/trusted`,
  `PUT /api/watcher/hints`), and acknowledging or resolving a duplicity alert
  (`POST /api/watcher/alerts/{id}/acknowledge`, `POST /api/watcher/alerts/{id}/resolve`).
  Reading any of these is open to the owner's own controllers.
- which front ends of a utility app people may sign in through: changing the
  owner's switches (`PUT /api/assets/{id}/front-ends`) and declaring, once, what
  an older app offers (`PUT /api/assets/{id}/front-ends/offered`). A paired
  controller may read the setting (`GET /api/assets/{id}/front-ends`).
- the lock of a logged-out identity, as ADR-074 decides: asking whether the
  identity is open (`GET /api/lock/state`), logging in (`POST /api/lock/unlock`),
  logging out (`POST /api/lock/lock`) and setting or removing the optional
  identity secret (`PUT /api/lock/secret`, `DELETE /api/lock/secret`). A paired
  controller never opens or closes a device's identity; a locked phone is
  unlocked by its person logging in on it.

The list lives in one place, `controllerOwnerOnly` in
`identity-agent-core/server/what_a_controller_may_reach.go`, with a one-line
reason for each. Handlers do not re-check ownership for actions the gate opened
to controllers: a handler that needs to know its caller acts for the owner asks
`isOwnerOrItsController`, and an action that must stay closed to a controller
goes on this list instead.

**Every other action a controller takes, and every capability an AI agent
invokes, passes one check.** `sandbox.MayThisPersonDoThis` asks two questions in
order:

1. Is this person's identity score (0-100) at least the action's minimum? The
   minimum is `DefaultMinimumScore` (80) unless the action sets another: a
   capability by `minimum_score` in its registry record or manifest entry, a
   controller route in `controllerMinimumScore`.

   An action can also say that it needs no score, with `NoMinimumScore`
   (-2147483648 where it is written as a number). It is then open at every score,
   and with nothing measured, to whoever the second question and the owner-only
   list let do it. This is not the same as saying nothing: an action that sets no
   minimum, or sets 0, needs 80, so forgetting to set one does not open an action
   to everybody. Any other negative number is a mistake and refuses everybody.
   Only the core's own table can say it of a controller route, or set one below
   80; an add-on can make an action harder to take and never easier. An app sets
   the minimum of its own capabilities, this mark included; the caller still
   needs the grant. The owner is not yet shown a capability's minimum when
   granting it. One action in this repository says it: a borrowed controller ending
   its own authorisation, so that nobody is kept from leaving.
2. May this person do this action? A placeholder that always says yes until roles
   (owner, admin, employee) are built.

The controller path calls it for every route not on the owner-only list. The
governance gateway calls it where it authorises a capability invocation, after
ingress authorisation and before the action is recorded and run, and capability
discovery (the MCP tool list, search and describe) asks it too, so a capability
the caller would be refused is not offered. An AI agent's other requests — the
scoped HTTP routes it reaches with its token — are governed by its grant's scopes
as before and do not pass this check.

**The check compares scores, never named levels.** A badge (green at 80 and
above, amber 40-79, red below 40) and a level are derived from the score for
display, and never the other way round, because a badge cannot be turned back
into a score. A vouched statement's level is derived from its score in the same
way.

**Until human authentication is built, every person scores 80.** One function,
`authprovider.UntilHumanAuthenticationIsBuilt`, returns a measured result with
score 80 and provider `placeholder-until-human-authentication`. A controller's
request that carries a statement vouched for by the key device, made within the
last five minutes, uses that statement's score instead. An AI agent's score
comes from the same placeholder.

**Development and production builds authorise identically.** The
development-only stand-in is removed. What differs between the builds is
attestation and its trust anchor (ADR-043), and nothing else.

**Machines authorised before grants were recorded are re-granted by the owner,
never automatically.** This is unchanged from ADR-044 as amended on 2026-10-22:
nothing in the grants file tells such a machine apart from a row somebody added
to it, so start-up grants nothing.

## Consequences

- A controller can create and manage AI agents, mint their tokens, issue and
  revoke credentials, manage stored keys and backup destinations, and approve
  employees, without a statement nothing can yet produce.
- A controller can create tokens, AI agents, AI agent bodies and member approvals
  that keep working after the controller's grant is revoked or expires. Each is
  recorded against the controller that made it (`made_by_controller` on a token
  and an AI agent, `approved_by_controller` on a member, `decided_by` on a body).
  Removing them when the controller is revoked is future work.
- While the placeholder stands, a controller can avoid a low vouched score by
  sending no statement at all, and is then judged at 80. A vouched score is
  meaningful only once real human authentication replaces the placeholder; then
  a missing statement must count as nothing measured.
- A controller can publish or withdraw where one of the identity's pairwise
  identities is reached, so a compromised one can stop messages arriving on
  that relationship until the owner publishes again.
- Removing a machine (`DELETE /api/controllers/{aid}`) is owner-only, so a stolen
  laptop is removed from the device holding the identity's key, not from another
  computer. *(Changed 2026-12-30.)* A machine approved only for a while (`scoped`)
  may end its own authorisation, and no other, with `POST /api/controller/give-back`;
  one the owner keeps (`enrolled`) is ended only by the owner. A request signed before
  the machine was approved again ends nothing. Activity records which machine ended
  its own.
- An action can be made harder to reach by setting its minimum above 80, or
  easier, below 80 or with the mark. With the placeholder in place, an action
  set above 80 is closed to everybody without a vouched statement that meets it.
- Replacing the placeholder with real human authentication, or the permission
  placeholder with roles, changes one function each and nothing that calls them.
- The earlier design kept rotation reachable from a controller, at the strongest
  level, so that a stolen key device would not leave the identity unrotatable.
  That level was never reachable, and rotation is now owner-only by decision
  rather than by accident.

## Amendment 1 (2026-11-30): a controller may carry a backup only an owner can open

**Status:** Accepted. **Amends:** the owner-only list's entry for backups.
**Relates to:** ADR-029 (backing up without the recovery phrase), ADR-039 (a backup is of an
identity, not of an installation).

### What changes

The owner-only list says:

> backups: retrieving, exporting or pulling back an archive;

That entry gains one exception. A controller may ask for a complete archive that nothing but
an owner's key opens, that needs the holders' shares where the owner has set them. It asks by
`POST /api/backup/owners-copy`.

The case is an Identity Agent on a machine its owner rents. The owner's desktop is a
controller of it. The owner wants the backup on a device of their own, and could not get it.

Archives are closed to a controller because an archive is the identity to anyone who can open
it. This archive is different: the controller cannot open it. It carries the archive as any
holder of somebody's backup does (ADR-039).

### What the Identity Agent checks

It makes a new archive with no root seed, recovery words or passphrase. It refuses before
making one if it was never given an owner's key to seal to. Before answering, it reads the
header from the bytes it is about to send and checks that:

- the archive is complete: a full archive that restores on its own;
- every key slot is sealed to an owner's key (`sealed_x25519_v1`, ADR-029); and
- there is no passphrase layer.

It refuses otherwise, and says the backup can only be saved from the owner's own device.

The archive goes to no destination and does not change what the next scheduled backup builds
on. One is made at a time, and none larger than the most an archive may be when it is stored
or fetched back.

### What the carrier can read

Whoever carries the archive can read its clear header: the identity's identifier, when it was
made, its tiers and that it is complete, the names, sizes and digests of the files in it, how
many owner keys it is sealed to, whether holders' shares are needed, and the key of the machine
that wrote it. It never names the owners (ADR-029).

### What stays

Exporting an archive into the machine's own export folder (`POST /api/backup/export`),
pulling one back from a destination (`POST /api/backup/pull/{destID}`) and retrieving a
recovery archive (`POST /api/recovery/retrieve`) stay owner-only. Each can hand over an
archive the machine itself, or a passphrase, can open.

### Alternatives rejected

**Hand the controller the newest archive a destination holds.** Rejected. It may be a delta,
which restores nothing on its own, and it may be old. The copy is made and checked at the
moment it is handed over, so it is complete, current and only an owner's key opens it.

## Amendment 2 (2026-11-30): abandoning a restore and whether a restore waits are the owner's

**Status:** Accepted. **Amends:** the owner-only list's entry for recovery.
**Relates to:** ADR-029 (backing up without the recovery phrase).

### What changes

The owner-only list says:

> recovery: verifying a recovery archive, starting, activating or cancelling a recovery,
> setting who holds a recovery and the duress policy, and agreeing to hold, approving or
> giving up a share of somebody else's recovery;

That entry also covers two more actions:

- abandoning a restore that has begun and cannot finish, which puts back what it wrote
  (ADR-029 Amendment 4), by `POST /api/recovery/sessions/{id}/abandon`; and
- setting whether a restore started on this Identity Agent waits out a cancel window before it
  may be finished, by `PUT /api/recovery/restore-wait`.

Each decides whether and when an identity comes to exist on this machine, which is what the
entry closes to a controller in every other case.

### What stays

Every other entry of the list, and the rest of this one.

## Amendment 4 (2026-12-07): asking a machine to replace an organisation's lost one is the owner's

**Status:** Accepted. **Amends:** the owner-only list's entry for who the owner is.
**Relates to:** ADR-087 Amendment 6 (an organisation's owners alone change its keys and its
owners).

### What changes

The entry for who the owner is ("… the machine-owner identity, its signatures and adopting a
machine …") also covers asking a machine that waits to be owned to replace an organisation's lost
machine, by `POST /api/organisations/{aid}/replace-machine`. The route signs as the owner identity
the organisation's log names and starts the owners' ceremony that names the new machine's key, so it
is the owner's, as adopting a machine is.

### What stays

Every other entry of the list, and the rest of this one.

## Amendment 5 (2026-12-14): declining what the owner was asked is the owner's

**Status:** Accepted. **Amends:** the owner-only list, which gains one entry.
**Relates to:** ADR-094 (an owner consents from the device that holds the key).

### What changes

The list gains `POST /api/owner-consents/{id}/decline`, "declining what the owner was asked is the
owner's answer". A controller may ask the owner for an owner-only request (ADR-094) and may
withdraw what it asked, but declining is the owner's answer to it, so the gate refuses it to a
controller at any score, before the handler runs.

### What stays

Every other entry of the list. Asking (`POST /api/owner-consents`), reading how a request stands and
withdrawing it stay open to a controller, as ADR-094 says.

## Amendment 6 (2026-12-22): listing what waits for the owner is the owner's

**Status:** Accepted. **Amends:** the owner-only list, which gains two entries.
**Relates to:** ADR-094 Amendment 2 (the owner's device asks what waits for it).

### What changes

The list gains `GET /api/owner-consents`, "what waits for the owner is for the owner's own device to
read", and `GET /api/waiting-requests`, "what waits for this person's answer is for the person at
this device". The first gives what opens every request waiting for the owner, whoever asked it; the
second asks every organisation the device owns, as its owner.

### What stays

Every other entry of the list. A controller still reads and withdraws the requests it asked for, one
by one, as Amendment 5 says.

## Amendment 7 (2026-12-26): nobody stores a credential's record directly

**Status:** Accepted. **Replaces:** the text of this amendment of 2026-12-24, which put `POST /api/store/credential`
on the owner-only list. **Amends:** nothing on that list; it says why the route is not there.

### What changes

The core does not serve `POST /api/store/credential`, to the owner or to a controller, so the list has
no entry for it. A credential's record decides what this identity has issued and what still stands, and
other checks read it, so each record is written by the route that issues, records or receives the credential.

- **Issued here.** `POST /api/credential/record` checks that the identity's key log anchors the credential.
  The store checks whether that log holds its revocation: if it does, the credential is kept as revoked,
  whatever the record given says, and a record that still said otherwise is corrected when the server starts.
- **Received.** It is kept where its contents digest to its identifier. A W3C document that
  states its identifier is kept as the owner hands it in.
- **A record that says withdrawn** is not replaced by one that says otherwise. Where neither a record
  nor a log shows whether its credential stands, it is recorded as revoked, and Activity tells the owner to issue it
  again if it is still wanted.
- **Where the log cannot be read** at an event that names the credential, the credential is not newly recorded as in
  force, received or accepted.

### What stays

Every entry of the list, `POST /api/store/event` among them. A controller still issues and revokes
credentials through the routes that do so, and those keep the record themselves.

## Amendment 8 (2026-12-24): answering a restore is the owner's, and a check follows every route

**Status:** Accepted. **Amends:** the owner-only list's entry for recovery, and how the list is kept.
**Relates to:** ADR-029 Amendment 6 (a restore by an owner's approval), ADR-087 Amendment 6 (an
organisation's owners alone change its keys and its owners).

### What changes

The entry for recovery also covers the owner's device's side of a restore by an owner's approval:

- reading the code a machine shows (`POST /api/restore/device/look`), which opens the backup's key
  with the owner's;
- approving (`POST /api/restore/device/approve`), which releases that key to the machine and starts
  the change of the identity's keys;
- declining (`POST /api/restore/device/decline`), which is the owner's signed answer; and
- asking what became of it (`POST /api/restore/device/outcome`), which signs the restore's rotation,
  or opens the owners' ceremony that makes it, where one waits for this owner.

Each uses the owner's key, so each is done on the device that holds it.

The list is still written by hand, with a reason for each entry. A test now follows every route the
gate opens to a controller, from its handler through the calls this repository's code and keri-go
can make from there, and fails where one that is not on the list can:

- make a key a person owns a machine or an organisation with, or a key for a purpose the source does
  not tell (one read from a package variable or made from a number);
- sign an event of an owner identity's log;
- open, or hand over, the key that opens a backup; or
- make a rotation, or commit a prepared event to a key log.

It takes the routes from the router of a server with every part that routes are mounted for (assets,
sign-in, OIDC, witness, watcher and updates among them), and the calls from the source, so a new
route is judged without being named anywhere. Where a named function wraps handlers, every handler
given to it answers for the route, and the test fails where one of them is not named where it is
given, as when a helper or another wrapper passes on what it was given. It also fails for any other
handler without a name of its own and for middleware put round one route, neither of which it
follows, for middleware anywhere that can do one of the four,
and for an owner's purpose written in a package variable's declaration. It goes no further at a few functions that
lead to one of these uses and give whoever asked no use of the owner's keys; each is named in the
test with the reason. What it does not see is under Limits.

### What stays

Every other entry of the list. The test does not judge the entries outside those four kinds, such as
signing with the identity's own key, interactions in its key log, sealed requests or exporting an
archive: which of those are the owner's stays as decided above.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| The test follows this repository's routes, not an add-on's | Coverage | No: an add-on closes its routes by its own rule (`Addon.ControllerOwnerOnly`) and tests them | Run the same test where an add-on is built in | tracked |
| A route mounted only for a part of the server added later is followed once the test's server is given that part | Coverage | No: every part the routes are mounted for today is there | Give it the part with the route | none |
| It does not follow a function kept in a field or a variable and handed on, uncalled, for another function to call, nor one handed to middleware that runs round every route | Coverage | No: the four routes are found without it | Follow those too | tracked |
| It does not follow a call a library makes back into this code, such as an HTTP client's transport, or an `http.HandlerFunc` called through `ServeHTTP` | Coverage | No: the four routes are found without it | Follow those too | tracked |
| It does not see a purpose a library writes, such as one decoded from a request into a `keyderivation.Purpose`, nor one that a function or an `init` puts inside a package variable | Coverage | No: no code here does that | Count those too | tracked |
| It reads the code built by default for the system it runs on | Coverage | No: the routes are the same on every system | Run it with each system's build settings | tracked |
| It judges only the four kinds of use above | By design | No: the other entries are held by the test that compares the list with this record | None: which of them are the owner's is a judgement | none |

## Amendment 9 (2026-12-24): a schema says who may have its credentials issued

**Status:** Accepted. **Amends:** what a controller may issue and revoke, and the owner-only list, which gains five
entries. **Relates to:** ADR-045 Amendment 5 (what an asset's grant and body are issued by, and read as),
ADR-061 (a credential is issued by the device that holds the key).

### What changes

`POST /api/credential/issue`, `/prepare` and `/record` take a credential of whatever schema their caller
names, so "issue a credential" is not one action. Who may have one issued is stated with each schema
(`schemas.MayHaveItIssued`), and has three answers:

| Who | Schemas today |
|---|---|
| Nobody, over these routes | every grant and body built from the asset template, in every version |
| The owner only | Guardianship, School Pickup Authorization, Identity Attestation, Contact Attestation, Proof of Age, and any schema the core does not carry |
| The owner, or a computer they authorized | Employee Authorization |

A schema that does not say is nobody's, so one added later is closed on these routes until somebody
decides.

Of these schemas, a controller has only an Employee Authorization issued. Opening another to controllers is a
decision, written where that schema is defined and in the table above.

A credential of a schema that is the owner's is revoked only by the owner, whoever had it issued
(`POST /api/credentials/{said}/revoke`), and that includes a schema the core does not carry. A controller goes on
revoking an employee's credential, and grants and bodies.

One check, `mayBeIssuedHere`, asks this on all three routes, before anything is signed, anchored or kept.
`/record` reads the schema from the credential's own bytes. A credential already kept is answered as it is
and nothing is written. Claims that name a holder (`i`) name the one the credential is issued to, or
`/issue` and `/prepare` refuse them.

**Whose guardian the owner is, is the owner's to say.** Making a guardianship issues a Guardianship credential
beside its record, so it asks the same check, and the owner-only list names it too, so that a controller is
refused at the gate. Changing one, ending one and emancipating its dependent are on the list with it: the
record says of whom the owner is a guardian, and whether they still are.

**What a credential rests on is the owner's to say.** `/issue` and `/prepare` refuse a controller that names edges
(`mayNameEdges`); edges that are empty name nothing. An Employee Authorization that `/issue` issues to a dependent,
with no edges named, names the Guardianship credential of a guardianship in force: that edge repeats what the owner's record says.

**A credential that only the owner has issued counts only where the key log shows it.** Its record alone does not
show that it was issued: an earlier version let a computer store the record of one. It is in force
where the record holds the credential its identifier commits to, and the key log kept here, judged with its
signatures, anchors that credential. Its issuer is this identity, or, for a credential issued to a contact, this
identity's own identifier with that contact, for as long as they are one: the log of that identifier goes with the
contact. A schema the core does not carry is among these. What the owner is told of one that is passed over, and
what a log that cannot be read means, are as for a grant (ADR-045 Amendment 5).

The gate's list names routes, and these routes stay open to a controller for the one schema, so the check is
the handler's. It asks for the owner by name (`theGateAdmittedTheOwner`, `isOwner`): not being a controller
does not make a caller the owner.

The owner-only list gains `POST /api/guardianship`, `PUT` and `DELETE /api/guardianship/{id}`,
`POST /api/guardianship/{id}/emancipate`, and `GET /api/grants/to-look-through`, "which grants there are to look through is for
the owner to read". It shows what a controller asked for (ADR-045 Amendment 5).

### What stays

Every other entry of the list. A controller still has grants issued through the routes that grant an asset
or approve its machine, each with its own checks, and still revokes the other credentials.

## Amendment 11 (2026-12-25): a controller may set how long a sign-in to a utility app lasts

**Status:** Accepted. **Amends:** the owner-only list, which loses one entry.
**Relates to:** ADR-072 Amendment 9 (how long a sign-in lasts is set per utility app), ADR-066 (what
ends a sign-in early).

### What changes

`PUT /api/assets/{id}/sign-in-lifetime` leaves the list. How long a sign-in lasts is a setting of
daily operation: whoever runs a utility app changes it from the computer they work at, through the
one check, as they change any other action not on the list.

**One rule for a person and an organization.** The list is one list, so this holds on a person's own
paired computer as it does on an organization's.

**Each change is recorded, or it is not made.** Before the time is saved, a row is written to the
Identity Agent's signed activity log: the controller's identifier, or the owner's, the utility app,
the time before and after in words ("45 seconds", "12 hours", "1 year"), and when
(`asset.sign_in_lifetime.set`, status `started`). A second row
says whether it was then saved. Of several owners the row names the one who signed the request. A
change made at the computer itself, or in a sealed message, carries no such name: the row then names
the only owner, or else the identity. Where the first cannot be written or signed, the request is refused
(503) and the time stays. Where the time itself cannot be saved, it stays too, and the next try is
recorded like any other. The core changes an asset as it is at that moment, under one lock
(`asset.Handler.ChangeAsset`, which an add-on uses too), so no other setting saved at the same time
puts an earlier time back. The owner and a controller read the log (`GET /api/activity/invocations`),
and `GET /api/assets/{id}/sign-in-lifetime` gives the latest change beside the time.

**A front end knows before it offers the change.** The same read says `controller_may_set`. An
Identity Agent from before this amendment has no such read, and keeps the setting to the owner, so a
front end on a controller offers the change only where the read answers with `true`.

### Why the risk is small

- A longer time signs nobody in. Each sign-in still needs that person's own approval on their own
  Identity Agent, and a longer time counts only from the next one, so it gives nothing to a sign-in
  already made.
- A shorter time counts at once, for everybody signed in. The most a controller does with it is to
  make people sign in again, and the owner sets the time back.
- Removing a person ends their sign-ins at once, and every use asks again whether the utility app
  still stands behind them (ADR-066), whatever time was given.
- What ends a sign-in at once does so whatever time was given: the person removed, the front end
  switched off, the credential withdrawn, the person signing out. The owner and a controller choose
  among the same times (ADR-072 Amendment 18).
- The record names the controller and keeps the name the owner gave it, so the owner sees which one
  changed it, also after removing it. Removing it does not put the time back: the owner sets that
  again.

### What stays

Every other entry of the list, the rest of a utility app's sign-in settings among them. A stranger, a
website, a utility app and an AI agent neither read nor change the time, directly or through a relay.
The time given when a utility app is made is part of making it, which a controller could already do,
and is not recorded as a change.

## Amendment 13 (2026-12-30): on a person's own device, the person there sets the backup

**Status:** Accepted. **Amends:** the owner-only list, which gains entries that count on one kind of device.
**Relates to:** ADR-029 Amendment 10 (the core is told what kind of device it runs on).

### What changes

On a person's own device (`persons-device`), these are owner-only, `ownerOnlyOnAPersonsDevice` beside
`controllerOwnerOnly`:

- the backup configuration (`PUT /api/backup/config`): whether and when backups run, and where they go;
- adding, changing or removing a destination (`POST /api/backup/destinations`,
  `DELETE /api/backup/destinations/{id}`), and the sign-ins destinations use
  (`POST /api/backup/credentials`, `POST /api/backup/google/start`, `POST /api/backup/google/complete`).

On a machine (`machine`) a controller changes all of these as before, through the one check.

**The kind of device decides because it says where the owner is.** A person's device has its person in
front of it, so nothing is lost by asking them there. Nobody sits at a machine: a controller is how its
owner sets it up. The kind is declared before the core starts and is never taken from a request.

A destination recorded before this rule stays as it is, on or off. The person changes or removes it on
the device. A front end on a person's device therefore needs a page for destinations: a list, and a way
to add, switch and remove one.

### What stays

What the device holds for others (`PUT /api/backup/offer`) a controller still changes, on either kind of
device. It is about other people's backups, not where this device's own go, and a front end may have its
only switch for it on the computer. It can move to the person's device once there is a switch there.

A controller reads the configuration, the status, the offer and what is held, on either kind of device.
It still asks for a backup to the destinations that are on (`POST /api/backup/trigger`) and for a
complete copy only an owner can open (Amendment 1).
