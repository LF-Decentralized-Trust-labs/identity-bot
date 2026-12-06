# ADR-034 — An instance is told who may claim it, before anyone can reach it

**Status:** Accepted
**Date:** 2026-08-06
**Builds on:** ADR-032 (an identity can name who owns it, from its first event)
**Refined by:** ADR-036 (the identifier sent ahead is pairwise, never a root)
**Amended:** 2026-11-30 — From the moment a machine prepares a founding, it keeps the exchange, and the claim it admitted, in its store until the founding is committed or ends (see Amendment 1)
**Amended:** 2026-11-30 — A founding that expires or is cancelled leaves the machine told as it was before prepare, until a commit or a restart (see Amendment 2)
**Amended:** 2026-11-30 — A machine can be told to expect a restore of a named identity, approved by a named owner identity, in place of a founding (see Amendment 3)
**Amended:** 2026-12-05 — A restore expectation may name the path a machine is served under, the exchange carries the machine's URL, and the answer names what it holds (see Amendment 4)

## Context

Some Identity Agents are set up by one party and claimed by another.

Somebody buys an always-on Identity Agent and it is started for them before they have
touched it. A family member configures a small computer for a relative. An
organisation has an Identity Agent prepared by whoever runs its machines. In each case
there is a window — sometimes seconds, sometimes days — where the Identity Agent is
running, reachable, and belongs to nobody yet.

ADR-032 settled what happens at the *end* of that window: the identity names its
owner in the event that creates it, as an anchor seal, and because a KERI
inception event's identifier is derived from its own content that naming cannot
later be removed. It says nothing about how the owner's identifier reaches an
Identity Agent that has no owner to authenticate.

That gap had an answer in practice, and the answer was wrong.

**What it used to do.** The Identity Agent minted a claim code for itself and served it on
an unauthenticated route. Anyone who could reach a fresh Identity Agent could ask for the
code and use it to become its permanent owner. The route had to be
unauthenticated — there was no owner yet to authenticate against — so the secret
that decided ownership was published to whoever asked first.

On a machine on somebody's desk that is survivable, because reaching it means
being in the room. On a machine reachable from the internet it is not survivable
at all, and "reachable from the internet" is the whole point of an always-on
Identity Agent. The first person to find the address owned it.

The defect was not the missing authentication. It was the direction: **the Identity Agent
was deciding something it cannot know.** An Identity Agent that has just started has no
way to find out who paid for it, who was promised it, or who is coming. Whoever
started it knows all three.

## Decision

**An Identity Agent does not decide who owns it. It is told, before anyone else can
reach it, and it refuses everyone else.**

Concretely:

1. **The Identity Agent mints no claim code and publishes none.** Its pairing offer
   discloses the pairwise AID it is about to publish as an OOBI anyway, and an
   attestation of what it is running where the hardware can produce one. Nothing
   that decides ownership.

2. **Whoever provisions it mints the claim token** and pushes it inward —
   `POST /api/provisioning/expect`, carrying the token and the AID that will
   present it.

3. **That must happen while the provisioner is the only thing that can reach the
   Identity Agent.** Ordering is the security here, not decoration. Once the Identity Agent is
   published, anyone can speak to it; being first has to be guaranteed, and it is
   only guaranteed before publication.

4. **The first expectation wins and the rest are refused.** An Identity Agent takes the
   answer it is given once. A second caller — including one that got there
   through a race — is told it has already been told.

5. **Claiming checks all three things**: the token matches, the presenting AID
   matches the one the Identity Agent was told to expect, and the owner's public key is
   present and well formed. Then, and only then, the Identity Agent founds its identity
   naming that owner per ADR-032, and refuses every later claim permanently.

6. **The expectation is memory, not storage — on purpose.** An Identity Agent that has
   restarted has forgotten, and whoever provisioned it re-arms it as part of
   bringing it back. That keeps the authority with the party that has it, rather
   than letting a stale file on disk decide ownership after a restart.

Two routes stay unauthenticated, and the reasoning has to hold because an
outside reader can check it: `GET /api/provisioning/pairing` and
`POST /api/provisioning/expect`. Both run only while the Identity Agent has no identity,
both stop answering the moment it has one, and neither discloses anything that
is not about to be published anyway. An Identity Agent with an owner answers `409` to
both — the window closes on success and does not reopen.

## How the claim reaches the person, and why the number of codes differs

*Added 2026-08-13, because the answer looks inconsistent from the outside and is
not.*

Being told who may claim an instance settles WHO. It says nothing about how the
claim token gets from wherever it was minted to the device that will use it, and
that is a different question with a different answer per case. **The number of
codes a person is shown follows entirely from whether there is a hand-off
between devices.**

There is a hand-off whenever the party that STARTS the setup is not the party
that HOLDS the key. A code — shown on a screen, scanned by a phone — is how the
token crosses that gap. Where one device does both ends, nothing needs to cross
and no code is shown.

| Case | Codes | Why |
|---|---|---|
| A computer in front of you | **one** | The computer shows it; the phone scans; there is one exchange. |
| An instance you asked for, from the device holding your key | **none** | The same app asked for the instance and claims it. Nothing crosses. |
| An organisation on a computer in front of you | **one** | The organisation is set up at a desktop; the key is on the phone. |
| An organisation on a rented instance | **two** | The same gap, plus a wait: one to agree, and one when the machine is up. |

**The second code in the last row is not ceremony.** The instance does not exist
when the first is scanned, so there is no token to carry yet. The window that
token stands for starts when the SECOND code appears — when the person can
actually act — rather than when the instance was asked for, or a slow start
would spend the window before anybody saw it.

**A code is never what authorises the claim.** It is a hand-off, and it is
readable by anyone who can see the screen. What authorises is the claim proving
control of the identity the instance was told to expect. That is why the count
can differ between cases without the security differing: showing no code, one,
or two changes how the token travels and nothing about what is checked when it
arrives.

## Consequences

**Whoever provisions an Identity Agent can decide who owns it.** That is not a weakening,
it is the honest shape of the situation: they started the machine, so they were
always able to hand it to somebody else instead. Naming the owner in advance
makes the decision explicit and, once claimed, permanent and publicly checkable
from the key event log. What it removes is the *stranger's* ability to decide.

**An Identity Agent nobody was expecting cannot be claimed at all.** An Identity Agent that was
never told what to expect accepts nothing from anybody. That is the right
failure — a claimable-by-anyone Identity Agent is worse than an unclaimable one, and the
unclaimable one is recoverable by telling it.

**The provisioner holds a mapping** from claim token to owner AID, for as long as
the claim is outstanding. That is real and worth stating plainly: the party who
started the Identity Agent knows who it was started for. They already know, because
somebody asked them for it.

**The person doing the claiming must still look.** Everything above defeats the
attacks that were anticipated. The owner's app additionally mints a nonce and
refuses any returned link that does not carry that nonce back — which stops an
unsolicited link from asking somebody's Identity Agent to adopt a machine a stranger
controls — and then shows the address in plain text and waits. That last step is
what covers the attacks that were not anticipated.

## Alternatives considered

**Authenticate the pairing route.** There is nobody to authenticate as. This is
the state before an owner exists, which is the state that needs solving.

**Let the first claimant win, and make the address hard to guess.** This is what
was happening. It makes ownership a race, and an address that is published in an
OOBI is not a secret.

**Have the Identity Agent verify a payment receipt.** It moves the trust to the payment
provider and requires the Identity Agent to talk to one, which an Identity Agent that has not been
claimed should not be doing. It also fails for every Identity Agent that was not bought.

**Persist the expectation to disk so it survives a restart.** Tempting, and
rejected: it would let a file left on disk decide ownership later, and the party
who should be deciding is available and is already involved in the restart.

## Amendment 1 (2026-11-30): what a machine keeps across a restart during a founding

**Status:** Accepted. **Amends:** decisions 5 and 6, and the paragraph on unauthenticated routes.
**Relates to:** ADR-087 decision 7 and its Amendment 1, ADR-038 Amendment 2.

### What changes

ADR-087 decision 7 requires a prepared founding to survive a restart, and that founding exists only
because the expectation admitted a claim.

### Decision

1. **Decision 6, "The expectation is memory, not storage — on purpose", still holds before a
   founding is prepared, and no longer after.**
2. **From prepare, the machine keeps in its store**, written before it answers: the claim it was
   told to expect; the request to prepare exactly as received; the signed text built from it; each
   signature over it; the key logs it carried, as verified; the prepared event and its signature;
   the founding salt; the time prepared and the time it expires; and its derivation index.
3. **It is kept until the exchange is committed, or ends by expiry or cancellation.** Then the
   expectation and the request are removed, and what ADR-087 Amendment 1 keeps of the exchange
   stays. After expiry or cancellation the machine is untold, as after a restart under decision 6,
   and whoever set it up tells it again.
4. **After a restart, the machine loads a kept exchange only if it checks out.** It checks again
   that the stored signed text is built from the stored request and that each signature verifies. It
   derives the key from the stored index and salt and checks it is the prepared event's key. It
   checks that the expiry is no later than 24 hours after the time prepared. Any failure, or a time
   past its expiry, ends the exchange as expired: its salt and prepared event are erased, and what
   ADR-087 Amendment 1 keeps of an exchange that expired stays. A loaded exchange stands as before:
   the same prepare gets the same event, and a commit that anchors it is accepted.
5. **While an exchange is prepared, the machine counts as told** (decision 4). A different
   expectation is refused. The same expectation it already holds is answered as already held, not
   as a refusal.
6. **Decision 5's "Then, and only then, the Identity Agent founds its identity naming that owner
   per ADR-032, and refuses every later claim permanently"** now reads: it prepares a founding
   naming that owner (ADR-087 decision 6), and refuses every later claim once one is committed.
7. **Unauthenticated routes.** Besides the two the Decision names, the routes that prepare, commit
   and cancel a founding and ask what became of an exchange answer before any owner exists. Each
   is checked by what it carries: prepare by the claim's signatures, commit by the owner's anchor,
   and cancel by the claimer's signature or by being made at the computer's own screen. The status
   route still answers after founding. That is safe because it tells only whether the machine is
   being founded and the identifier its published key log carries.
8. **Whoever provides a machine erases its store** before setting it up for anybody else.

### Why this does not reopen decision 6

Decision 6 stops a file left on disk from deciding ownership after a restart. What is kept here
decides nothing new: the claim was proved before it was written, the prepared event names one owner
and cannot change, it is committed only with that owner's log anchoring its exact bytes, and it
lapses after 24 hours. Before prepare, while the expectation still decides who may claim, nothing is
written.

### What stays as it was

Every other decision of this ADR, and the rejection of persisting the expectation to disk, which
still holds for an expectation that has admitted no claim.

### What existing deployments must do

Nothing. No machine prepares a founding before ADR-087 ships, so no exchange exists to keep.

## Amendment 2 (2026-11-30): a founding that ends without a commit leaves the machine told

**Status:** Accepted. **Amends:** Amendment 1, item 3. **Relates to:** ADR-087 Amendment 1 (expiry
and cancellation).

### What changes

Amendment 1 item 3 says: *"After expiry or cancellation the machine is untold, as after a restart
under decision 6, and whoever set it up tells it again."* It now reads:

After expiry or cancellation the machine keeps, in memory, the expectation it held before prepare,
exactly as it was: the same claimer may begin and prepare again with the same claim token, and every
other expectation is refused as before. The expectation is cleared when a founding commits, and lost
at a restart as decision 6 has it; a prepared exchange restored at a restart (Amendment 1 item 4)
puts its claim back, and that claim is kept in the same way when the exchange then expires or is
cancelled. A request made at a computer's own screen, where whoever
scanned the code first holds the exchange, cancels any founding begun from that scan and clears the
expectation the scan set, whether or not a founding is under way, so the person there can have
another device scan. It never clears an expectation that whoever set the machine up gave it. The stored copy of the claim that Amendment 1 item 2 describes is still removed with the
exchange.

### Why

An untold machine that is already reachable is claimed by whoever reaches it first: anybody could
post their own expectation to a rented machine whose founding expired or was cancelled, and found it
for themselves on hardware somebody else pays for.

### What stays as it was

A restart still leaves the machine untold, and whoever set it up re-arms it then (decision 6).


## Amendment 3 (2026-11-30): a machine told to expect a restore

**Status:** Accepted. **Amends:** decisions 2, 4 and 5, and the paragraph on unauthenticated routes.
**Relates to:** ADR-029 Amendment 6 (the recovery exchange), ADR-087 decision 5 and Amendment 1,
Amendments 1 and 2 above.

### What changes

An Identity Agent with owners is brought back onto a new machine from its backup. Until now a
machine could only be told to expect a founding, and a machine told anything refused every restore,
because a restore would give it an identity the claimer had not asked for. A new machine set up to
receive a restore therefore had no way to be told so, and no way in at all.

### Decision

1. **Whoever sets the machine up may tell it to expect a restore instead of a founding.** It uses the
   same route, `POST /api/provisioning/expect`, while it is still the only party that can reach the
   machine (decision 3). Besides the claim token and the owner identity, the request names what is
   expected (`expect`), the identity to be restored (`identifier`), and the origin at which it will be
   reached (`origin`). `expect` is `restore_identity`
   for a restore that goes live, or `backup_check` for a run that checks an archive restores and then
   wipes everything it restored (ADR-029 Amendment 6). Without `expect`, a founding is expected, as
   before, and `origin`, if sent, is the origin the machine is served at (ADR-062, amendment of
   2026-12-03).
2. **The expectation holds five things:** the claim token, what is expected, the identifier of the
   identity to be restored, the owner identity whose approval it will accept, and the origin at which
   the machine will be reached (`origin`), which its offer and its hardware's statement then name. A restore is
   approved by that owner identity's signature, and that identity must be an owner of the identifier
   in its own key log and anchor it there (ADR-087 decision 3). The machine checks both logs itself
   before it opens anything. Naming them in the expectation decides which identity may arrive; it
   never stands in for that check.
3. **A screen code never sets a restore expectation.** A computer showing a pairing code accepts only
   a founding from it. A restore is for a machine that proves what software it runs; a restore onto a
   machine that cannot is not built.
4. **What a restore expectation opens.** It opens only the routes of the recovery exchange: begin an
   exchange with an archive, read its offer, approve or decline it, cancel it, and ask what became of
   it. Each runs only while the machine holds no identity and the expectation stands, and each is
   checked by what it carries: begin and cancel by the claim token, approve by the owner identity's
   signature, decline by the same signature, and the offer and status by nothing, since they disclose
   only the archive's clear header and the machine's own attested keys. Only a correctly signed
   approval or decline by the expected owner identity changes an exchange; anything else is answered
   with a code and changes nothing. The archive is read as a stream, up to a stated size.
5. **What stays closed.** The founding routes (begin, prepare, commit) are refused. So is every
   restore by recovery phrase: a machine told to expect a restore is restored by its owner's approval
   alone. Every route that needs an owner stays closed until the restore has written the identity,
   and is then the restored identity's owner's.
6. **One expectation, and one exchange, at a time.** The first expectation wins, of either kind
   (decision 4). A machine told to expect a founding refuses a restore expectation and every restore,
   as before. A machine told to expect a restore refuses a founding expectation. The same restore
   expectation it already holds is answered as already held. A founding and a restore are kept in
   one exchange store, each exchange with its kind, so "one exchange at a time" is one rule. The
   refusal of a restore on a machine that holds an expectation now tells the two kinds apart: a
   founding expectation refuses every restore; a restore expectation refuses every restore but the
   exchange it admits.
7. **How it ends.**
   - *Restart.* The expectation is memory, as decision 6 says. An exchange that was begun and not
     approved is forgotten with it, archive included. An exchange whose approval was accepted, but
     whose import had not begun, ends: the content key is held in memory only, so it is gone, and
     nothing was written. Whoever set the machine up tells it again. Once the import has begun, the
     machine holds the identity, the restore resumes from the stage it reached (ADR-029 Amendment 4),
     and no expectation is needed any longer.
   - *Expiry and cancellation.* An exchange that expires before it is approved, is cancelled, or is
     declined by the owner's device leaves the machine told as it was before the exchange began, as
     Amendment 2 says for a founding. The same party may begin again with the same claim token.
   - *Refusal after approval.* A restore refused after it was approved leaves the machine with no
     identity and the expectation as it was. The machine has wiped what it opened.
   - *Success.* A restore that goes live clears the expectation, as a commit does. A check run that
     has answered, whether it passed or not, clears the expectation and refuses every later
     expectation and exchange until its store is erased (Amendment 1 item 8). It is spent.
8. **Unauthenticated routes.** The routes of item 4 join those Amendment 1 item 7 lists. The status
   answer is signed, as a founding's is (ADR-087 Amendment 1 item 2), and tells only what the offer
   already told: whether a restore is under way, and its outcome.

### What stays as it was

Every other decision of this ADR and of Amendments 1 and 2. A founding expectation still refuses
every restore. Who sets the machine up still decides what it accepts, and still cannot decide that a
stranger's approval counts: only the owner identity the restored identity's own log names, and
anchors, can approve.

### What existing deployments must do

Nothing. No machine holds a restore expectation before this ships.

## Amendment 4 (2026-12-05): a machine served under a path, and an expectation that says what it holds

**Status:** Accepted. **Amends:** Amendment 3 decisions 1 and 2. **Relates to:** ADR-029 Amendment 6
(the recovery exchange) and `contracts/recovery/recovery-exchange.md`.

### What changes

A provider may publish many machines on one hostname, each under its own path, so the hostname a
connection names does not say which machine it is for. Amendment 3 had the exchange carry only the
machine's origin. The owner's device then reached the shared origin, where no machine answers, and a
restore onto such a machine could not finish. And whoever set a machine up could not tell a machine
that held the restore it was told from one whose software ignored `expect` and held a founding
instead, because both answered the same.

### Decision

1. **With a restore, the expectation may also name a path** (`path`): where beneath `origin` the
   machine is served. It is one or more segments, each `/` then letters, digits, `-`, `_`, `.` or
   `~`, never `.` or `..`, with no trailing slash, query, fragment or percent-encoding. A path sent
   with a founding, or one not of that form, is refused and the machine stays untold.
2. **The exchange carries the machine's URL**, its origin then its path, in place of its origin: the
   offer's and the approval's `machine_url`, the restore code's `at`, and the value the attestation
   binding covers. The owner's device reads the offer, approves, declines and asks the outcome at that
   URL, and records the restored identity there. Where an origin is what is meant (the origin the
   machine is served at, which it signs key proofs for, and the address it publishes), it stays the
   origin.

   **Why the machine's own URL.** A restore is a bootstrap. The new machine holds no identity until
   the restore lands, so nothing can reach it through the URL relays the identity is otherwise reached
   by: there is no enrolment of it on one yet. The owner's device therefore talks to the machine where
   its provider publishes it, and the attestation binding pins that URL. Once the identity is live,
   everyday access to it goes through its URL relays, as for any Identity Agent, and its address
   record names a URL relay's address again once it has one.

   **Limit.** Until then, the address a restored identity publishes is an address record, which
   names an origin and nothing after it (ADR-062, "Not covered"). For a machine served under a path
   that is the shared origin, where this machine alone does not answer: the owner's device, which
   recorded the machine's URL, reaches the restored identity, and a counterparty resolving its address
   does not. *Known fix, not built:* an address record that carries a path (ADR-062). The same holds
   for a machine founded under a path.
3. **A restore expectation is answered with what it holds**: `expect` in the answer names the kind of
   restore now held, also when it was already held. Whoever set the machine up treats an answer
   without it as a machine that did not take the restore.

### What stays as it was

Everything else in Amendment 3. The path decides only where the machine is reached; who may approve,
and what the machine checks before it opens anything, are unchanged.

### What existing deployments must do

Nothing. No machine had been set up to receive a restore, and no owner's device had approved one,
before this ships. The signed approval's field is renamed from `machine_origin` to `machine_url`, and
the contract's worked examples are produced again with a path in the machine's URL.
