# ADR-075: A Contact Is Refused on Proof of Duplicity

**Status:** Proposed
**Date:** 2026-11-12
**Deciders:** Rob Andersen
**Amends:** ADR-024 (KERI Network Participation)
**Amended:** 2026-12-01 — an alert's kind is part of what identifies it, and what a duplicity alert that cannot be written costs (see Amendment 1)
**Amended:** 2026-12-22 — one fork has one alert, the alerts kept about an identity are bounded, an alert that cannot be written is held until it is, and a store that cannot be read refuses (see Amendment 2)
**Amended:** 2026-12-27 — every route that takes in a key log asks through one function (see Amendment 3)

---

## Context

An Identity Agent asks standing watchers whether the key history a stranger
shows it is the one they have seen. A standing watcher answers a signed digest.
From a bare digest the agent cannot tell a real fork from a watcher that is
broken or lying, so refusing on one watcher's digest lets any single watcher
freeze a person out of a contact, and refusing only when several watchers agree
needs several independent operators that do not exist yet.

KERI does not settle duplicity by counting. It settles it by evidence: two
events at one sequence number, both validly signed by the controller. A watcher
cannot forge that, because it does not hold the controller's keys. So the
question to put to a watcher that disagrees is not "how many of you agree" but
"show me your copy of the log".

## Decision

1. **A disagreeing watcher is asked for its log.** When a standing watcher's
   digest differs from the log a contact presented, the agent fetches that
   watcher's copy (`GET /witness/kel/{aid}`: each event as published, with every
   controller signature, and any rival events the watcher kept) and judges it
   itself. A watcher that agrees at the presented tip is also asked whether it
   holds an event after it, so a presenter showing an old key state is found, and
   it is asked for its log whenever its signed answer says it holds a rival
   branch at or below the place asked (item 10). Nothing the watcher says is
   believed; everything is checked.
2. **The judging uses one validator.** The watcher's log must verify as a whole
   (self-certifying inception, every event signed by the key state in force), and
   each of its events the presented log lacks is admitted to the presented log
   with keri-go's `SignedKELResult.Admit`, the same rule a witness applies. No
   second validator is written.
3. **Proof refuses.** Two correctly signed events at one place, where `Admit`
   refuses the second as `FaultPlaceTaken` and the second verifies against the
   state before that place, are proven duplicity. One watcher's evidence is
   enough. The contact is refused (HTTP 409, code `duplicity`), and the alert
   stores both signed events and the signed log up to the place before them, so
   anyone can re-verify the fork from the alert alone, without trusting this
   agent and whatever becomes of the kept log (`Evidence.Reverify`).
4. **A recovery rotation is not duplicity, whichever log holds it.** A rotation
   at a place already held replaces only the interactions after the last
   establishment event. If the watcher's log carries it, the presented log is
   stale and is replaced (item 6). If the presented log carries it, the watcher
   is merely behind: nothing is refused and the watcher is not flagged. The same
   holds for a rival the watcher kept: an interaction the retired key signed at
   the place the recovery rotation holds is superseded, not a second history, so
   a thief who plants one cannot get an honestly recovered identity refused. The
   hosted watcher does not keep or serve such a rival as a conflict either (item 9).
5. **A watcher whose branch does not verify is the faulty party.** Its answer is
   ignored for this contact, an alert is raised about the watcher (kind
   `watcher`, which blocks nothing), and the contact is not held. The same goes
   for a watcher that holds exactly the presented events yet gave another digest.
   Every rival a watcher serves is examined: one that does not verify flags the
   watcher and is set aside, and a valid one behind it is still acted on.
6. **A watcher that is ahead updates the key state.** Validly signed later
   events mean the presenter showed a stale key state, and a rotation may have
   retired the key it ends on. The agent adopts the latest verified log before it
   verifies or keeps anything signed, on every route that reads a log: OOBI
   resolve, add contact, credential verify and credential sign-in. Every log that
   is ahead of the presented one is compared with the others before one is
   chosen, never the longest: two that conflict and both verify are proof of a
   fork (a thief could win by holding the longer branch), one that supersedes the
   other by recovery wins, and one that is only a part of the other is the
   shorter. This agent's own kept log is one of them: a presented branch the
   kept log has superseded by recovery is not refused (the controller did
   nothing wrong), and the kept log is handed back, so what is verified is
   verified against the recovered keys and never the retired ones.
7. **What cannot be proven is shown, not acted on.** A watcher that withholds its
   log, cannot be reached, or disagrees while the presented log came without its
   signed bytes is the same as no watcher. The disagreement is shown to the owner
   as an escalation and refuses nothing. A delegated rotation at a place already
   held is not by itself duplicity (whether it may replace the held event turns
   on its delegator's log, which the agent does not have), so it is unprovable
   here and handled the same way. A check that cannot be completed (a fault in
   what this agent keeps) refuses the log, on every route, and is shown as
   "unchecked", not as a finding about the identity: it never lets a log
   through as if nothing had been found.
8. **Standing watchers are for coverage, never a vote.** Any one honest watcher
   that holds what the controller published is enough to show a fork, so several
   raise the chance one does. Nothing counts watchers or operators to decide a
   refusal. An organisation is advised at least two standing watchers, and five
   to seven. That is advice about reach: the Identity Agent does not count or
   enforce it. There is no "held" state and no grouping of watchers by operator.
9. **A hosted watcher keeps and serves the other branch, and every signature.**
   A watcher service keeps a correctly signed event that conflicts with the one
   it holds, as published, beside the first-seen one (which is never rewritten),
   and serves it with the log, so it can hand over the evidence; it does not keep
   an interaction a held recovery rotation replaces. An event is judged against
   the signing threshold of the key state in force, and every signature that
   verified is kept and served (`cesr_signatures`, with `cesr_signature` the
   first), so an identity with several keys is proven or cleared as keripy would.
   Its `first_seen_at` dates the first digest it held at that place, from its own
   observations; a digest served later can be recomputed from what is held, so
   the date is a first sighting's and not a history of the digest.
10. **A digest answer says whether the watcher holds a rival.** The signed
    statement gains one line, `rival_at_or_below=true`, written only when true,
    so an answer without a rival is the text it always was and neither value can
    be turned into the other without breaking the signature
    (`witnessproto.DigestStatementWithRival`, with test vectors in
    `kel-digest-statement-vectors.json`). A watcher whose digest matches the
    presented log but which says it holds a rival is asked for its log, which a
    digest of its own branch could never show.
11. **A fixture shared by both sides.** `witnessproto.KelLogContractFixture` is
    one multi-key identity with a conflicting event, as a watcher is sent it,
    serves it and answers digests about it. The agent's `FetchLog` and a hosted
    watcher's `GET /witness/kel/{aid}` are each tested against it, not against a
    fake of their own.

The agent's own record is judged the same way. It keeps the signed log it first
saw and last accepted for each contact, only from a log that verified under its
controller's signatures, and a later log that verifies is judged against it with the same
rules as a watcher's log: events admitted to the kept log, a recovery rotation
replacing only the interactions after the last establishment event. A later log
that goes on from the kept one, or is an older part of it, or carries a recovery
rotation over what the kept log held, is not duplicity and becomes the kept log
where it moves it on. Two validly signed events at one place that no recovery
explains are duplicity, shown by both events. A first sighting from a log that
proved nothing is remembered as a digest but marked unproven: a later log that
verifies replaces it, and a log that does not never contradicts it into a
refusal, so showing an agent a made-up log for somebody else's identifier cannot
get that identifier refused. A repeat contact whose log differs is refused on
proof, by the kept log's events, never on a bare digest. A first-seen row from
before the signed log was kept says so (it has a digest and no log), and a
difference from it is shown to the owner and refuses nothing, as is any other
the kept log cannot settle (a delegated rotation at a taken place).

## Consequences

- With one standing watcher, which is how an agent runs today, a real fork shown
  by that watcher refuses, and a watcher that is wrong cannot refuse anybody.
- Proof here is controller signatures only: the inception is self-certifying and
  every event is signed by the key in force. Witness receipts are not checked,
  because two events at one place that the controller signed are duplicity
  whatever witnesses received. A log that needs several controller signatures is
  not proven by a watcher that serves only one signature per event, so it shows
  as unprovable and may flag that watcher; the hosted watcher serves every
  signature (item 9).
- A rival event signed under a key a later establishment event has retired
  counts as a fork only where no recovery rotation retires it, as in keripy: an
  interaction the retired key signs at the place a recovery rotation holds is
  superseded and is not duplicity. A retired key's interaction anywhere else
  that the owner's own later events do not replace is still two validly signed
  events at one place (the open question below).
- Two watchers that are each ahead of the presented log on different branches
  are compared with each other (item 6): a fork between them refuses.
- A watcher that gives another digest while holding exactly the presented events
  is shown to the owner and not flagged, since the two sides may digest different
  renderings of the same events.
- A watcher whose log is too long to fetch (the read is bounded), that would not
  show its log, or that served it without signed bytes is unprovable, so it
  refuses nothing.
- A log is checked up to 1,048,576 names over all its witness lists (keri-go's
  bound). The identity writes those lists, so a watcher that shows a longer log
  is not flagged for it. The events before the one that passes the bound are
  judged like any others, against the presented log and against the other
  watchers' logs, so a fork among them is proven however long either branch
  grows. A rival that passes the bound is passed over and hides no other. Only
  where no fork is found is such a log unprovable; it is never the log to go on
  with.
- A key that was once valid can still make the owner's log look like a fork. A
  holder of a retired key, or of the current one, who gets a validly signed
  event to this agent first leaves the owner's genuine log refused at that place
  as duplicity, as KERI's first-seen rule and keripy have it; nothing here
  distinguishes the owner's event from the key-holder's, and this is kept as
  proof for now (the open question above). A recovery rotation of the owner's
  moves the kept log on only where it can replace the key-holder's events,
  which it cannot once the owner's own later events follow them. While an alert
  about it is open, the contact stays held unless the default standing watcher
  positively matches, so the owner resolves the alert first.
- A watcher that matches the presented log but holds a rival says so in its
  signed answer and is then asked for its log (item 10). One that holds a rival
  and does not say so is trusted no further than any watcher: the fork is shown
  to whoever presents the rival branch.
- The proof of a stored alert is re-verifiable from the alert alone. The signed
  log below the contested place is stored with it, so the two events can be
  checked against the key state they were signed under after the kept log has
  moved on.
- A route to list standing watchers and the screens for proven duplicity and a
  flagged watcher are not part of this decision (see the watcher screens).

## Amendment 1 (2026-12-01): An Alert About a Watcher Does Not Hide a Duplicity Alert, and What a Lost Alert Costs

**The open alert is the hold.** A refusal on proof refuses the one check that
found the fork. What holds the identifier at the checks after it is the open
duplicity alert: while a duplicity alert about an identifier is open, no check
of it comes back confirmed unless the default standing watcher positively
matches the log. So an alert that is not stored costs more than a record: with
none open, nothing stops the log kept first from being confirmed at its next
check.

**An alert's kind is part of what identifies it.** An alert is identified by
its identifier, sequence number, both digests, the second it was detected in
and its kind, and an alert about a watcher also by that watcher's address.
Before this amendment the kind was not part of that. A watcher flagged in the
same check as a proven fork could raise an alert with the same five values, and
the store then ignored the duplicity alert as one it already had: the proof was
not kept and no duplicity alert was open. An alert about a watcher now neither
hides nor resolves a duplicity alert, here or when a backup is restored, and an
alert about one watcher never stands in for an alert about another flagged in
the same second.

**One presented log has one open alert against its rival.** However many checks
find it, and whichever second each writes in, the store keeps one. Open
duplicates already stored are collapsed to the oldest when the store is
upgraded; the oldest takes the evidence, where it had none, and the earliest
time the owner acknowledged any of them. Alerts about watchers are not
collapsed.

**An alert resolved and raised again within a second is a new alert.** An
alert's time is kept to the second. A log refused again within the second its
earlier alert was resolved in gets a new open alert, stored under the next
second, so the resolved one is never handed back as the alert that holds. The
time is moved on by at most sixty seconds. Past that the write is refused, and
limit (a) below applies.

**The write is not dropped with the caller, and waits for a busy store.** The
alert's write is detached from the request that caused it: a cancelled request
or a client timeout does not stop it. An attempt waits for a locked store as
long as the store's own busy timeout, five seconds as an Identity Agent opens
its store. A write the store still refuses as busy or locked is tried again for
two seconds, counted from that first refusal, and every attempt first reads
whether an alert for this log is already open. A check that finds a fork while
the store is locked is therefore answered later than before: after about ten
seconds when the lock outlasts everything, and never later than two busy
timeouts and the two seconds.

### Limits

Both are as they stood before Amendment 2, which builds the two fixes.

(a) **Fixed by Amendment 2.** When the alert cannot be written (the store stays
locked past its busy timeout and the retry, or the write fails for another
reason), that check is refused but nothing holds the identifier afterwards, so
the log kept first comes back confirmed at its next check. The fix is to keep
the pending alert in memory and write it before answering the next check about
that identifier.

(b) **Fixed by Amendment 2.** The two logs of one fork can each be refused on
their own proof and each record an alert, so resolving one leaves the other
open. The fix is one alert per pair of rival digests, whichever of the two logs
was presented.

## Amendment 2 (2026-12-22): What Has Been Proven Is Not Lost

**One fork has one alert.** A fork is two signed events at one place of a key
log, and that is what an open duplicity alert is now identified by: the place
and the two events its evidence names, in one order. The same fork met from its
other log, from a log one event longer, or from a witness that holds the second
event adds no alert, and the owner resolves it once. An alert whose evidence
names no events, raised before evidence did, is identified by the place and the
two digests it was raised on, in one order. Open alerts already stored about one
fork are collapsed when the store is upgraded: the oldest with proof stays,
unchanged, with the earliest time the owner acknowledged any of them. An open
alert beside a resolved one about the same fork stays open, because nothing
stored says whether the fork was met again after it was resolved. An open alert
without proof is given the first proof found of its fork.

Since one alert stands for a fork met at any tip, the standing watchers are
asked about it at the place its two events stand at, besides the tip it was
raised at. One that disagrees there keeps the identifier refused. The default
watcher need not answer there, since what it matched at the tip covers the log
below it.

**A restore goes by the fork too.** What the owner had seen of an open alert in
the backup is carried to the open alert about that fork here, whenever each was
raised, unless an alert about that fork is resolved: then the open one may be
about the fork met again, which the owner may not have seen. A backup's open
alert is not added where the owner had seen, and has resolved, the alert about
that fork here since the backup's was raised. What was resolved without proof
neither closes an alert that has proof nor keeps one out, and an alert held on
both sides with proof on one keeps the proof.

**The alerts kept about one identity are bounded.** At most eight open alerts
with proof are kept about one identity's forks, and at most eight about one
watcher's answers on it. One open alert holds an identifier, and whoever can
sign one second event can sign any number, so further ones add nothing. The
first proofs are the ones kept. A fork past the bound is refused like any other,
and is kept if it is met again once an alert has been resolved. One a
witness holds is judged again until then.

**An alert the store does not take is held until it does.** It is kept in memory
from before its write until it is stored. While a proven fork's alert is held,
every check of that identifier is refused. It is offered to the store again
before the next check of that identifier is answered, about every minute
besides, and when the Identity Agent is stopped. This holds for every kind of
alert; only a duplicity alert holds the identifier.

**A store that cannot be read refuses.** Item 7 already says that a check which
cannot be completed refuses the log. Every read a check rests on now ends it
that way when it fails: what was first seen, the kept log, the open alerts, and
which watchers are asked and trusted. A list of watchers that does not parse is
one that cannot be read. None is taken for a store that holds nothing. A
verdict of duplicity shown to the owner is not replaced by a later one while it
cannot be read whether its alert is still open.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| An alert that is held is lost if the program ends before the store takes it: a crash, or a stop while the store still refuses. A fork is then refused again only when it is shown again. | Outside our control | No: the hold outlasts the failed write, which is what this is for. | None: nothing can be kept where nothing can be written. | none needed |
| While an alert is held it is not in the owner's list of alerts, so the owner sees the refusal and its reason, and nothing to resolve yet. | Accepted by design | No: the identifier is refused, and the alert is listed as soon as it is stored. | None: an alert is resolved in the store, which is what is refusing. | none needed |
| A kept key log whose row in the store cannot be read back refuses every check of that identity until a backup is restored over it. | Accepted by design | No: passing the log would be passing what cannot be compared. | None: the row may be the one that shows a fork. | none needed |
| Alerts already stored past the bound stay when a store is upgraded, and a restore can bring back a backup's beside the ones here. | Accepted by design | No: no new ones are added, and no proof is deleted. | None: the owner resolves them. | none needed |
| A standing watcher that keeps only the tips it met has no answer at the place of a fork, so a second watcher that met the other branch only at another tip does not keep the identifier refused once the default watcher agrees with the log. | Accepted by design | No: the alert stays open, and the default watcher has to match the log at the tip and where the alert was raised. | None: a watcher can be asked only about what it kept. | none needed |
| An alert raised without proof, before alerts held any, is not joined to one with proof that was raised at another tip of the log. Both can then be open about one fork, and a restore can bring back a backup's beside the one resolved here. | Accepted by design | No: each stays open until the owner resolves it and holds the identity as any open alert does, and no proof is lost. | None: the alert without proof does not say where its two logs part, and no new one is raised without proof. | none needed |
| Recovery alerts are not bounded. | Accepted by design | No: each is a rotation signed with the identity's next keys, handed over by one of its witnesses. | None: each names a rotation that has to be taken up, and none may be missed. | none needed |

## Amendment 3 (2026-12-27): A Key Log Is Taken In One Way

**One function takes in somebody else's key log.** Item 6 names the routes that
ask the standing watchers. They are now every route that takes a log in, and
they ask through one function (`checkKeyLog`): an address that is added,
resolved or scanned, an introduction, a first message, a contact's key read
again before it is used, a contact's log extended by its witnesses, and the
issuer of every credential in a chain. It asks the watchers, this agent's own
record and the open alerts first, and then verifies the log.

**Nothing else can keep a log.** The function that keeps a contact's log takes
only what the check gave back. A test reads the code and names whatever keeps or
verifies a log by another way. Where a log is read and not taken in (this
agent's own, or one read to answer a single request), the code says so and why
beside the call, and the test looks for that reason.

**An open alert holds a contact already known, and an identity that shows no
log.** A contact scanned again is not handed back while an alert about it is
open, a request that waited for the owner is asked about once more when it is
accepted, and no new address is taken for a contact that is held. An identity
that publishes no log while an alert about it is open is refused, since there is
nothing a watcher could match. A key checked shortly before is not used again
once a check has refused. Resolving the alert ends its hold on every route at
once. A log that a later check again proves to fork is refused again, and raises
a new alert, unless it was sent unasked.

**A log sent unasked is refused, and raises no alert.** A first message carries
its sender's log, and an introduction names an address to read one at. Nobody
here asked for either, and the sender chose which identity it names. Such a log
is refused on the same proof, and on an alert already open. It raises no alert
of its own, and it is not kept in this agent's record of what it has seen of that
identity, which later logs are judged against. So the two histories it showed
are not kept as evidence. A log the owner asks for by adding, scanning or using
a contact is recorded and raises alerts as before.

An unasked log that is not refused may still be kept as the contact's log, as a
first message and an introduction always could. It is kept only where it brings a
new key state, or where no verified log is held. One that merely adds
interactions to the log held changes no key, and the log held stays.

**A check runs to its end.** It does not stop when whoever sent the log hangs
up, because a question cut short would read as a watcher that cannot be reached.
Each question has its own time limit.

**Where no watcher is trusted, none is asked.** Only an answer
signed by a watcher the owner trusts, or one shipped as trusted, is ever used. No
watcher is shipped as trusted today, so an owner who has named none has nobody
told whom they deal with. An owner who trusts one has it asked on every route
above. That includes each sign-in, which records the site as a contact, so the
watcher can see which sites and when. The watchers an address names for itself
are asked only where the owner adds or looks up that address, not where it is
scanned or introduced.

**What refuses nobody is unchanged.** With no alert open, no standing watcher, one
that cannot be reached and one that cannot back up its answer are each no
watcher (item 7). A rotation and a recovery rotation are an identity moving on
(items 4 and 6), and the newest log is the one that is kept.
