# ADR-044 — An authorized controller does the application's work; the owner key does the root of trust

**Status:** Accepted, amended by ADR-050 and ADR-061
**Date:** 2026-10-18
**Amended by:** ADR-050 (One check for a controller's actions and an AI agent's capability calls, 2026-10-26), ADR-061 (Every key event is signed before it is added, 2026-10-31)
**Amended:** 2026-11-08 — A delegated identity is approved by the device that holds the key, and events written without it after the upgrade may be discarded where no witness can have seen them; an event marked unsigned at the upgrade is never discarded, only signed in place (see the two paragraphs before "What a Controller Grant shows")
**Amended:** 2026-12-11 — A machine whose Controller Grant no longer stands is refused at the gate on every route, not only where a credential is issued, and the limits of that check are stated (see "A grant that no longer stands is refused at the gate")
**Amended:** 2026-12-13 — A machine is admitted only once the key log kept here holds what the identity's witnesses hold (see the paragraph before "Consequences")
**Amended:** 2026-12-22 — A machine's removal is sent until every witness holds it, and the owner is told how many do (the last paragraph before "Limits")
**Amended:** 2026-12-26 — The owner's list says when each machine was last seen, and whether it calls itself a laptop or a desktop; neither decides anything (the last section before "Consequences")
**Amended:** 2026-12-30 — Where a borrowed machine ended its own grant, the device that holds the key is told so when it is asked to withdraw it (see "Decision", what the device is asked)
**Relates to:** ADR-042 (How an agent is reached, and who may manage it), ADR-038 (Who claims a machine is not who owns what it founds), ADR-027 (Hardware-gated signing-key custody)

## Context

An Identity Agent is often operated through a front end that is not the machine
holding the identity's key. The owner may sit at a **controller** — a paired
computer, or the owner's own app — that reaches a full Identity Agent running
elsewhere. This is
the ordinary case, not an edge case.

The router-wide authorization gate (`authorize` in `server/api_auth.go`) already
accounts for it: an owner-level route is served when the request is the owner
(`isOwner`), **or** when it comes from the owner's authorized controller
(`controllerActsForTheOwner`, gated by the deny-list in
`server/what_a_controller_may_reach.go`). The controller model is a
**deny-list**: a controller may reach any route that is not explicitly closed, so a route added later works for the owner's
own front end without anyone granting it — the opposite of an allow-list, and
deliberately so (an owner's front end should never be the one caller that cannot
use a capability an outside AI agent can).

But a number of handlers *also* re-checked `isOwner` directly, as the first thing
they did — a stricter, pre-gate test left over from before the router-wide gate
existed. `isOwner` is only true for a request that originates on the machine
itself, is sealed by the owner's own identity, or is signed with the owner key.
A controller reaching the Identity Agent over the network is none of those. So these
handlers refused the owner's own authorized front end even though the gate had
already admitted it — the owner, reaching their own Identity Agent through the very
mechanism built for it, was locked out of ordinary application work: creating and
managing a delegated AI-agent identity, minting its bounded token, reading the
capability registry.

## Decision

Authority has **two tiers, divided by what an operation touches** — not by which
handler it lives in.

**Root of trust — the owner key is required.** Anything that writes the state the
authorization decision itself later reads: the root seed, the identity record, the
owner-authority anchor, key events, signing as the owner of a machine, and the
controller-enrollment state. These stay owner-only — the closed group in
`what_a_controller_may_reach.go` plus the owner checks in their handlers. **A
controller may never write what decides who the owner is**, because a caller that
could do that could make itself the owner and open every other gate (the
escalation the policy file documents).

**Application operations — an authorized controller may do them.** Everything else:
the day-to-day work of running the Identity Agent. The authorized controller reaches these
through the router-wide gate, and **the handler adds no second owner-only check.**

Concretely, these are application operations an authorized controller may perform:
provisioning and managing a delegated AI agent identity; minting, listing and revoking
that AI agent's bounded token; and reading the capability registry. **Defining new
capabilities — importing a capability pack — remains owner-only**, because a pack
declares the host-control and egress properties the gateway reads when it authorizes
an invocation; importing one writes authorization-decision state, so it belongs with
the root of trust.

*Amended by ADR-050 (2026-10-26):* the paragraph below no longer holds. No action
is raised to a named level. A controller may do every action except an owner-only
list, and every other action passes one score-based check (default minimum 80)
shared with AI agents' capability calls; development and production authorise
identically.

**Minting a durable credential is raised to the verified level.** A few of these
application operations create a credential that outlives the request that made it:
provisioning an AI agent and minting its bearer token, re-issuing an AI agent's
capability grant, and changing its configuration — which model it reaches, with which
stored key. These are reached only by a controller that has proven the verified
authentication level — matching how issuing a credential is treated, because a
time-bounded controller compromise must not be able to leave behind standing
access that survives it. This is a
strength-of-authentication requirement, not a narrowing of what the controller may
do: the owner's authorized controller reaches that level the same way it does to
issue a credential.

**The gate, not the handler, decides authority.** The redundant in-handler `isOwner`
checks on application operations are removed. This makes the handlers consistent with
the gate and removes a second copy of the authority policy that would otherwise drift
from the one the gate enforces.

*Amended 2026-10-22.* **A controller's grant is a credential as well as a record.** When a
machine is granted, the identity issues it a Controller Grant (ADR-045) into its own
registry: the machine's key, label, grade, the signer it acts as, and its expiry. The
issuance is anchored in the identity's key log. The grant is recorded only once its
credential is, so nothing the machine asks for meanwhile is issued without naming it. A
grant that cannot be anchored is not made. Where the identity's key is held on another
device the grant is recorded with its credential pending on that device, and nothing is
written into the key log here. Re-granting a machine, or settling which signer it acts
as, issues a new credential and withdraws the old one first; if the old one cannot be
withdrawn nothing changes, so a machine never has two grants in force. Removing the
machine revokes its credential; the machine stops at once even when that revocation cannot
be written.

**Upgrading.** Machines paired, and AI agents provisioned, before machines and AI agents
were given grants have none, and are never given one from what is on disk: not at start,
not on a timer, not by asking. Every attempt to do that automatically turned a write to a
file into a grant the identity signed. Each waits for the owner's approval, given the
ordinary way: a machine is approved by granting it again (`POST /api/controllers`, which
no machine may call, with the note of ADR-041 Amendment 3, so by scanning its new code), an AI agent by setting its capabilities. The owner's request is
carried into the grant and checked against it like any other (ADR-045). Until then a
machine's requests that would issue a credential are refused, and an AI agent may do
nothing. `GET /api/grants/awaiting-approval` lists what waits, and for what. Where the identity's key is held on another device, a grant (a machine's, or an AI
agent's) asked for by a signed request is built here exactly as it will be issued, checked
against that request, and asked of that device on the signing-request queue, with the
credential, its issuance event and the interaction that anchors it; where the identity has
no registry yet, the registry's inception is asked for first and the grant built on it
once signed. The device checks what it is asked to sign itself and is shown only what the
credential says (ADR-045). The device signs through its own core, never by signing the
bytes alone: in one step its core checks the interaction, records it as the next event
of its own key log, and signs it, and it signs no second, different event at a place it
has already filled, since two signed events at one place would be duplicity. The device's key log
is then the identity's, and the Identity Agent takes up whatever the device has signed at
its next place, from the device's reply, from what the device answers when asked to sign
at a place already filled, or from the identity's witnesses, verified against the
identity's current key. It does so whether the request still waits, was refused or
expired, or was withdrawn, before it builds any grant and on every tick, so the two key
logs never diverge; signing is never split into a prepare and a commit, which would
reopen the duplicity it prevents. *(Scope, per ADR-061: this holds for the device that signs through its own core. Where a signer outside the core signs an event the core prepared, ADR-061 splits signing into a prepare and a commit and keeps duplicity out by having the signer reserve each place before it signs.)* A grant taken up that is no longer wanted (its machine
removed, its request withdrawn or changed) is kept so the registry's log is whole, is
never in force, and is withdrawn at once by a revocation the device signs on the same
queue; the device signs a revocation only of a grant its own key log issued. A withdrawal that
expires is asked for again on the next tick, and so is one that was never asked for, or that
was kept behind something that no longer waits: a grant marked withdrawing or superseded here,
which the key log issued and does not revoke, is asked for by itself, whichever version left
it so. The revocation names its issuance as the key log anchors it, not from what the engine
remembers, which is only what was issued since it was started. A revocation already made and
kept here, whose anchor the key log does not hold, is the one the device is asked to anchor: a
credential is revoked once, by one event. A grant is listed as `not_asked` until the device
has been asked, and the Activity list says once for each grant, by its kind and name, that it
was, or that it could not be. The device is asked for one thing at a time, and one function
(`askNext`) chooses the next: first the grants of machines that are gone, removed by the owner or,
for a machine approved only for a while, ended by itself (ADR-050); then new machines, which only
the owner asks for; after that everything a machine in force can ask for too, and within each of these
first come, first served. What is before the device stays there until it is answered or its
time is over, and what can't be asked for now is passed over and kept. So a removal left
unanswered holds up a new machine until the owner says yes or no. A removal stays the owner's
when it expires, when a place in the key log fills and when the key changes; after a refusal
it is theirs again once they ask again, and not when a machine does. The withdrawal of a
machine's grant that has no mark of who asked, as an earlier version kept it, is treated as the owner's
where the machine is no longer here under that grant. A withdrawal's request names the grant
from its credential (kind, name, a machine's key or what may be done, and when it was issued;
names and capabilities quoted, and cut where they are long), and says that it is the Identity
Agent's word that it was removed. Where the machine ended its own grant, the request says that
instead, and does not tell the owner to refuse what they did not do. Only a request signed by that
machine, to end its own grant, leads to those words. One the device refuses, which may be
the owner's choice, is not, and the grant is listed, in the waiting list and the log
check, as removed but still authorised in the published record, with the way to ask
again. Nothing already asked of the device, or already done, is asked of it again: a
second withdrawal of one grant is refused before it is built, the engine builds no
revocation of a revoked credential, and the device signs none its own log already made.
An event the device signed is taken up even where what it anchors cannot be kept here,
so the two key logs never diverge. Every grant revoked where the key is elsewhere, whether its
machine is removed, it is re-granted, an AI agent's grant is replaced or its body
removed, or it is revoked directly, is withdrawn the same way: marked withdrawing here,
never in force, and its revocation signed on the device; a machine re-granted there has
its old grant's withdrawal asked for ahead of the new grant. The engine itself appends no
interaction to a key log unless that identity's current key signed it, checked in one
place, so no path can leave an unsigned event there. *(Superseded by ADR-061, from here to "It changes once the app signs each event before it is added": every key event, rotations included, is now signed before it is added, through a prepare and a commit, so an identity whose key the app holds can rotate and interact, and no rotation is appended unsigned.)* Rotations are not yet held to this: a rotation is signed by its
new keys, which this Identity Agent does not hold (the owner's device, a recovering
client, or each owner in a multi-owner change), and today each of those signs it only
after it is appended. Guarding rotations needs the rotation built, signed by the new keys
and only then appended, which changes those apps; until then a rotation is appended
unsigned, as before this decision, except that where the identity's key is on another
device no rotation of it is made here at all (the rotation route, a recovery's rotation,
or changing who owns it): it would be appended unsigned and the key logs would split.
Break-glass root rotation, whose events are not signed by their keys either, is refused
whole until they are. The same holds where the identity's key is held by the app rather than
the core, as an app may hold it: the app signs an event only after the core has
added it, which is too late, so through the core such an identity can be neither rotated
nor extended (no interaction, no credential issued), and the core says so in those words.
Before this the core appended those events unsigned, so the key logs they made were not
valid. It changes once the app signs each event before it is added. An Identity Agent whose key log holds events written by an earlier version
without the key, which the device never had, asks the device for nothing and says so. *(This holds for the device that signs through its own core. Where a signer outside the core signs, ADR-061 section 3 answers a commit onto such a log `409 unsigned_history`, and the signer signs those events in place first.)* Only one
interaction waits for the device at a time, as each extends the same tip; another is kept
and built once the one before it is appended, refused or expired. When a signature comes back it must be over the request's own
payload, which must be the interaction kept; the grant is derived again from what was kept
and compared; the machine or AI agent must still be there, still be what the grant says,
and not have been granted anything meanwhile; and the request is checked again. Only then
is the grant appended with that signature, so both key logs hold the same event and both
send it to the witnesses; one built on a key log that has moved on, a registry's inception
included, is refused and built again. At most one grant waits for each machine or AI agent: asking
again, or removing the machine, withdraws the one waiting, and a grant the device refused
or let expire is listed so, for the owner to ask again. Until a grant is appended, the
machine or AI agent may do nothing it would allow, and nothing is written unsigned. A
machine or AI agent that already holds a grant is not re-granted from there, since its
grant could not be withdrawn there; approving an AI agent's body needs the
key and is refused there with that reason. *(Amended 2026-11-08: making an identity
delegated from this one, an AI agent, an app or another delegated asset, is no longer refused
there. See the paragraph below, which replaces the refusal.)* The key is elsewhere only where a seed is held
here and derives another key; a seed held here that cannot be read is a fault, answered as
unavailable, and nothing waits on it. A mark that a grant waits for another device is
believed only where the key really is elsewhere. A machine's signer is one of the identity's active signers. A machine
whose row no longer says what its grant credential says (machine, key, label, grade,
signer, end) is neither acted on, nor re-issued from, nor taken as saying who is speaking
from it. A credential is issued
on a machine's grant only while the grant is in force in the registry, and the grant
cannot be revoked while one is being issued on it.

*Amended 2026-11-08: a delegated identity is approved by the device that holds the key.*
Making an AI agent, an app or any other identity delegated from this one writes the
identity's approval of it into this identity's key log, as an interaction only its key can
sign. Where that key is on another device nothing is refused and nothing is written here:
the delegated inception and the approval are built here and kept, the asset is stored unable
to act (`approval_pending`), and the approval is asked of the device as a signing request of
the kind `delegation-approval`, carrying the inception so the device can check what it signs.
The interaction must anchor exactly that inception, which derives its own identifier, and
the device is shown that identifier and its key, with the name and kind this Identity Agent
gave it marked as this Identity Agent's own words (they are in no signed byte), and is told
the identity can do nothing until its grant is signed. The approval is chained ahead of the
registry and the grant: what is asked for the identity meanwhile is kept behind it. When the
signature comes back it must be over the approval kept, for the identity the asset is; the
request is checked again, and only then is the approval appended and the asset let act. While
the approval is pending, and once no request for it is open, the identity is issued nothing,
signs no sign-in challenge, publishes no key and has no messaging keys; the owner asks again
(`POST /api/assets/{id}/approval`). An approval the device refuses removes the asset.

*Discarding events written without the key.* An Identity Agent that holds interactions an
earlier version wrote into this key log without the key, which is now on another device,
cannot ask that device for anything, since it never had them. The owner may discard them
(`POST /api/key-log/unsigned-events/discard`), which sets them aside, never deleting, and
undoes what they anchored: a grant they issued is no longer in force, a registry whose
inception they anchored is not used and is made again on next use, and an identity whose
approval was among them waits for its approval afresh. An event marked unsigned at the
upgrade (ADR-061 §3) is never discarded: it may already be at witnesses, so it is only ever
signed in place. An unmarked one is discarded only where no witness can have seen
any of them: no receipt is held for any of them, and every witness the identity names has
answered, signed by itself, that it holds the log only below the first. A witness that does
not answer is not one that holds nothing. An earlier version sent unsigned events to
witnesses (ADR-061), and an interaction may not supersede an event, so a fresh event at the
same place would read as duplicity to whoever first saw the discarded one. Otherwise the
answer is `409`, pointing to signing them in place (`POST /api/events/signature`, ADR-061
section 3).

What a Controller Grant shows: that this Identity Agent, at that time, recorded the machine
as authorised and as whom, in a log anybody can check. It is issued on the word of the
device that paired the machine, so an Identity Agent whose operator controls it could issue
one to a key of its own. What cannot be made up afterwards is the machine's own signature
over each request, which every credential issued on it carries (ADR-045).

*Amended 2026-12-11.* **A grant that no longer stands is refused at the gate.** The row
for a machine is a file; its Controller Grant is what the identity signed. So the gate
holds every request a machine signs, on every route, to its grant as well as its row, and
refuses the machine where this Identity Agent's own store shows the grant no longer
stands: the credential is not on record, is marked withdrawn, or its kept transaction log
ends in a revocation; the row no longer says what the credential grants (machine, key,
label, grade, signer, expiry); a grant that waited for the device holding the key was
refused there or expired; or the machine was granted before and its row no longer names
a grant. A grant waiting for that device, including one kept behind another interaction
(every re-grant while the key is elsewhere waits behind the withdrawal of the grant it
replaces), is still waiting, and is not refused. Where the credentials cannot be read the
machine is refused. Whatever issues a credential or speaks for a person reads the
machine's row again, checks its expiry again, and holds it to the full check: that the
grant can be shown to stand, its kept log validated against the issuer's key log.

The gate does not run that full check on every request, because validating the issuer's
key log is too costly to do for each one. That leaves a stated limit. Two kinds of machine
are admitted by the gate without a grant that can be shown to stand: those paired before
machines were given grants, and those whose grant was issued before transaction logs were
kept, so its log cannot be shown. Both may use the routes that issue nothing, are refused
wherever a credential is issued or a person is spoken for, and are told
`your_grant_stands: false` with the reason. The fix is to list both among the grants
awaiting the owner's approval, with that reason, so the owner grants them again the
ordinary way (above), and then, after a cut-over owners are told about, to refuse both at the
gate until they are granted again.

*Amended 2026-12-13.* **A machine is admitted only on the key log the identity's witnesses
hold.** The revocation of a machine's Controller Grant is an event in the identity's
registry, anchored by an interaction in its key log, which its witnesses receipt. That is
the record that the machine was removed. The file of machines and this Identity Agent's own
record of the credential are copies of that answer on its disk, and a disk can hold an
earlier state than the key log has reached, as when a snapshot of it is put back. So,
before a machine's request is admitted:

- The key log kept here must hold everything the identity's witnesses hold of it. After
  each start the Identity Agent reads what its witnesses hold beyond its own log, as a
  restore reads it (ADR-061 sections 9 and 10): on its first tick where a machine is listed
  (or the file of machines cannot be read), or sooner, on the first request a machine
  proves it signed or when an add-on asks. It reads it again on each tick once the last
  check is five minutes old, and where a check failed, on the next tick while a machine is
  listed (or the file of machines cannot be read). A check
  stands for ten minutes: after that a machine is admitted only once it has been made
  again, and a check that fails admits no machine until one succeeds. An add-on that keeps
  something for a machine asks the same question first (`addon.Host.KeyLogIsLevel`), and
  holds it back while the answer is not known. Interactions beyond
  are verified after the log kept here and taken up as an interaction signed on another
  device is: appended at the next place, as published and signed.
- A read that too few witnesses answered does not end a check that still stands: where none
  that answered showed an event beyond the log kept here or against it, nothing new was
  learned. The last good check then goes on standing until it is ten minutes old, and no
  longer. After a start there is none, so no machine is admitted until a check succeeds.
- Time the Identity Agent's own machine slept counts. The age of a check, and the pause
  before the witnesses are asked again, are taken by the running clock and by the wall clock
  both, and either ends them. A wall clock set forward or back so causes at most one more
  read each time.
- A witness counts, here as in a restore, only where it also signs, over a nonce made for
  the question, that the newest event it holds is the one its signed notice states
  (`GET /witness/kel/{aid}/tip`), asked at the address that gave the notice. A copy it
  did not confirm is not judged here. A witness that holds nothing does not count here, even
  for a log that is its inception alone.
- Taking up an interaction without what it anchors, here or from the device that holds the
  key, records every credential on record that it anchors a later event of than its
  issuance as revoked, and removes from the file a machine whose grant that was, and the
  machine a revoked Controller Grant names where its row still waits for a grant. That
  includes a machine granted again since (which revokes its earlier grant): it acts again
  once the owner grants it.
- Until the log kept here has been found level after a start, a revocation taken up of a
  credential there is no record of removes every machine whose row names no grant: it may
  be the grant of any of them, given and taken away since, and nothing here says which.
  The owner grants the others again. After that it removes every machine listed before
  machines were given grants, and spares one whose grant waits for the device that holds
  the key, since that device revokes credentials of its own that have no record here.
- Once the log is level its seals are gone over, so a revocation of a credential on record
  that was kept without being recorded is recorded too, and the machine whose row names it
  is refused. A seal found there that names a later event of an identifier there is no
  record of (neither a credential on record nor a verified contact) removes every machine
  listed before machines were given grants, as a revocation taken up does. This pass is
  made at every check.
- The same is recorded wherever else an event signed outside this Identity Agent is added
  to the log kept here without what it anchors, before it is added: by the owner's commit
  of an event, by a restore, by taking up a log rotated elsewhere (ADR-016), and by a
  machine its owners list again (ADR-087). What goes over the log later only marks
  credentials it has a record of. Only a credential the identity itself issued is
  revoked by its log.
- A witness is asked where this Identity Agent sends it key events: at the address the
  registry of witness operators gives, or, for a contact the owner vouches for that is a
  witness, at the contact's. Where two contacts name one witness key both are asked,
  and the answer taken is one whose log verifies and is the log the notice signed by that
  key states: one the witness confirmed before one it did not, and then the one that goes
  furthest. Every one of them is waited for, so an address that does
  not answer can hold the reading to its deadline, 20 seconds.
- No machine is admitted where the witnesses cannot be read or too few answer and no check
  stands, where what they hold conflicts with the log kept here, where an event signed on
  the device that holds the key cannot be taken up, or where the witnesses hold an
  establishment event the log kept here does not. The machine is told which, and the witnesses are asked again
  after 30 seconds. Where too few answer time after time, that pause doubles, up to five
  minutes, and is 30 seconds again once enough have answered.
  A log behind a rotation is put right by a restore; a machine its
  owners have replaced stays so.
- Not being admitted for that reason is answered 503 with the reason `could_not_check`,
  and so is a request that rests on a record this Identity Agent cannot read. 403 says
  that the caller may not do this. A machine whose removal or withdrawn grant is on
  record here is answered 403, whether or not the witnesses answer; only where it cannot
  be read whether a new grant waits for it is it answered 503. Neither answer lets
  anything through, and whoever has not proved which machine, owner or application they
  are is told no more than the refusal they would get in any case.
- What an admitted machine's request may authorise is the check already made of every
  request (ADR-050): its Controller Grant must be in force in the registry kept here,
  which the steps above have brought up to date. A row put back in the file after its
  grant was revoked authorises nothing.

A request refused for any of this is spent, and is not admitted when it is sent again. A
witness whose served log stops short of the newest event it signed that it holds is counted
as not having answered.

A request nobody has proved they signed does not cause the witnesses to be asked and is
told nothing of the result. An add-on asks only for somebody who has proved something to it.

*Amended 2026-12-22.* **A machine's removal is sent until every witness holds it, and the
owner is told how many do.** A removed machine stops here at once. Another copy of the data
learns of the removal from the witnesses, so the removal is finished once all of them hold
the event that anchors it, not once the threshold does:

- The identity's key log is sent, on every tick, to each witness it names now until that one
  holds the log's last event, however many already do.
- Taking the machine off the list and recording that its grant is to be withdrawn are one
  write, so a removal is not lost where what follows it fails or is never reached.
- A removal that is not in the key log, because it could not be written when the machine was
  removed or because a rotation has superseded its event, is written into it on a later tick,
  once the witnesses, asked then, hold nothing the log kept here does not. Where the
  identity's key is on another device, that device is asked instead.
- `DELETE /api/controllers/{aid}` answers with `removal`, and `GET /api/controllers` lists
  `removals`, one for each machine whose grant was withdrawn and that has not been granted
  again. Its `state` is `recorded` (in the key log), `not_recorded` (still to be written),
  `waiting_for_device` (to be signed where the key is, with `withdrawal` saying where the
  asking stands: `waiting`, `queued`, `refused`, `expired` or `not_asked`), or `no_grant` (the machine held no grant in the key log, so there is
  nothing for a witness to hold). A recorded one carries `held`: `by` how many witnesses,
  `of` how many, the `threshold`, whether that is all of them (`by_all`), the keys it is
  `waiting_for`, and which of those a rotation has `replaced` since.
  Removing never waits for the witnesses, so the answer to the removal itself usually says
  that few or none hold it yet.
- The witnesses counted are those the log names at the removal's own place in it, which are
  the ones a copy of the log from then asks. A witness counts by what it last showed: its
  signed tip or its receipt for a later event, and, where it has shown nothing since this
  Identity Agent started, its receipt for the removal.

Limits. This rule is about admitting machines, and holds for what the key log anchors and
the witnesses hold.

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| A removal no witness holds yet is not known to an earlier copy of the disk. | Outside our control | No: it is sent until every witness holds it, and the owner can see how many do. | none, because a removal has to reach a witness before a witness can show it | none needed |
| A removal the owner's device has not answered holds up the grant of a new machine. | Accepted by design | No: the owner reads which removal it is, and yes or no brings the next request at once. | none, because removals come first | none |
| A witness that a rotation took out before it held a removal may never hold it, so that removal is never held by all. | Outside our control | No: the witnesses named now are sent it, and the one taken out is listed as `replaced`. | none, because a witness that is gone cannot be made to answer | none needed |
| An application has to show the owner how many witnesses hold a removal; the Identity Agent only answers it. | Not built yet | Partly: an owner whose application does not show it is not told. | Show it wherever a machine is removed or listed. | tracked |
| A witness is counted by what it last showed, and is asked again only once an hour or when there is more to send. | Accepted by design | No: a witness that has lost part of the log is asked, found short and sent it again within that time. | none, because asking every witness on every listing would load them for an answer that seldom changes | none needed |
| The revocation event is not fetched with the interaction that anchors it, so the credential is recorded as revoked here but its transaction log here stops at its issuance, and it is listed among the anchors not held. | Not built yet | No: the machine is refused on the record. | Read the event from the witnesses, which hold it. | tracked |
| An interaction is taken up with one signature, that of the key this Identity Agent's record names: one published with more is kept with that one, and one whose first signature is another key's is not taken up. | Not built yet | No: where it is not taken up, no machine is admitted. | Take up every published signature. | tracked |
| A machine that waits for its grant, or was listed before machines were given grants, can be removed though its owner did not remove it, where the witnesses hold a revocation of a grant there is no record of here; one listed before grants also where the log kept here holds one. | Accepted by design | No: it only takes access away, and the owner grants it again. | none, because nothing here says whose grant it was | none needed |
| A removal the witnesses hold reaches a copy of the disk that is already running within the ten minutes a check stands, not at once. | Accepted by design | No: it bounds how long, which is what the check is for. | none, because a read of the witnesses for every request would make every request wait for them | none needed |
| Every check asks each witness for its tip as well as its notice and its log, and holds every machine's request while it runs. | Accepted by design | No: it is the cost of a fresh answer. | none, because a notice alone can be an earlier one | none needed |
| Once witnesses that could not be read for some minutes answer again, a machine whose check has run out may wait up to five minutes until they are asked. | Accepted by design | No: a machine waits, and none is admitted meanwhile. | none, because asking more often would load witnesses that are already short | none needed |
| Where the Identity Agent's machine wakes, or its wall clock is set, while the witnesses cannot be read, the last check may end early, and no machine is admitted until they can be. | Accepted by design | No: a machine waits, and none is admitted meanwhile. | none, because a check whose age is not known is not one to admit on | none needed |
| An identity that names no witnesses has no record of its key log outside its own machine, so nothing here applies to it. | Accepted by design | No: witnesses are what give a key log a second holder. | none, because there is nothing to compare with | none needed |
| An Identity Agent that starts where it cannot reach its witnesses admits no machine until it can. | Accepted by design | No: the other answer is to admit on a log that may be out of date. | none, because waiting is the safe answer | none needed |

*Amended 2026-12-26.* **The owner's list says when each machine was last seen, and what it
calls itself.** An owner who reads a list of names cannot tell the computer on the desk from
one nobody has used for months. So `GET /api/controllers` may carry, for each machine:

- `last_seen_at`: when this Identity Agent last admitted a request the machine signed, by this
  Identity Agent's clock, recorded at most once a minute, and tried no more often where it
  cannot be written. A refused request is not recorded, and one that arrives while another is
  being recorded may not be.
  It is absent where nothing is known, and where the time lies ahead because the clock was set
  back since. It says that the machine reached this Identity Agent then, not that somebody was
  at it, or who.
- `form_said`: `laptop` or `desktop`, as the machine says in the header
  `X-IA-Controller-Form` beside its request. Any other value is dropped. The header is not
  covered by the request's signature, so it may choose a picture and nothing else.

Neither admits, refuses or removes a machine, and neither is part of anything signed. Both are
kept in a file of their own, apart from the grants, and only the last of each, never a history.
A machine is let in, and stops being let in, without waiting for that file, except in one case: where the
check against the witnesses finds a removal: requests waiting for that check wait for the file too.
The request that writes it, once a minute for each machine, and the answer to a removal may take a
few seconds longer where it cannot be written. What is kept of a machine is removed with it; where that
cannot be written, it is not shown, also not for the same machine granted again. The file is
not carried in a backup, as the list of machines is not. Whoever may read the list reads both:
the owner, and every machine that may act for this identity.

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| Everybody at a machine that may act for this identity sees when each of the others last did. | Accepted by design | No: they are the people who manage it together. Only the last time is kept, but a machine that asks for the list again and again, a borrowed one too, can note when the others were in use. | none, because it is what the list is for | none needed |
| A machine can call itself what it is not, and so can whatever stands between it and here. | Accepted by design | No: it changes a picture. Whatever stands between them also reads which of the two it is. | none, because nothing is decided by it | none needed |
| A machine that is switched on and asks nothing is not seen. | Accepted by design | No: the list says when it last asked. | none, because nothing else is known of it | none needed |

## Consequences

- The owner's authorized controller can do the application's work without the owner
  key signing each action. The owner key is reserved for the root of trust, where it
  belongs.
- An unauthorized caller is unaffected: the gate still denies it, and a controller
  still cannot write anything the authorization decision reads.
- The authority model is asserted in one place — the gate's route policy — rather
  than scattered across handler bodies.
- This is the single-controller model. A deployment with several distinct roles
  (different people allowed different subsets of the application) is a further
  refinement layered on top of this tier split, not a change to it: the root-of-trust
  line stays exactly where this ADR draws it.

## Scope

This ADR governs **who may invoke an operation**. What an AI agent's grant contains,
and how it is issued and verified, is ADR-045.
