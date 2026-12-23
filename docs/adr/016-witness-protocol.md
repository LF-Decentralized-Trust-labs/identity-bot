# ADR-016: Witness Protocol — Inter-Agent Witness Request Workflow

**Status:** Accepted. Three statements are superseded by ADR-070 (2026-10-24): that this is a stub, that at most 3 witnesses are served concurrently, and the description of the receipt. The endpoints and request workflow below stand.
**Date:** 2026-03-21

## Context

In KERI, a witness is an Identity Agent that countersigns key events and serves as an independent receipt point. Our Identity Agent implements the concept of `is_witness` (a boolean flag on a contact record) which tracks whether a contact's Identity Agent is currently serving as a witness for our key events.

The witness designation is **not** a contact relationship category chosen by the user. It is the result of a cryptographic protocol exchange between two Identity Agents. The user never manually assigns a witness — the agent does this automatically based on capacity and policy.

## Decision

### Two-Layer Separation

1. **Contact Type** (`contact_type` field) — user-facing relationship category managed by the user.
   Values: `general` | `trusted` | `professional`

2. **Is Witness** (`is_witness` field) — KERI protocol flag managed automatically by the agent.
   Set to `true` only after the witness exchange protocol completes successfully.

These two concepts are independent. A trusted contact may or may not be a witness. A witness contact may be categorized as general, trusted, or professional.

### Witness Protocol Flow (server-to-server, fully automated)

```
Requester Agent                         Recipient Agent
      |                                       |
      |  POST /api/witness/request            |
      |  { requester_aid, requester_oobi,     |
      |    event_json }                       |
      |-------------------------------------->|
      |                                       |
      |                           [Agent evaluates capacity & policy]
      |                           [Creates task: witness_request_received]
      |                           [Decides: accept or decline]
      |                                       |
      |  POST /api/witness/accept             |
      |  { task_id, requester_aid,            |
      |  { decision: "accepted"|"declined",   |
      |    reason }                           |
      |<--------------------------------------|
      |                                       |
      |  [On accepted: set contact.is_witness = true]
      |  [Create task: witness_request_sent → completed]
      |  [Emit WebSocket event]               |
```

### Key Properties

- **Server-to-server only** — no human action required or presented. Both accept and decline are automatic.
- **Task-based tracking** — a `task` record is created for each witness request (type: `witness_request_sent` or `witness_request_received`). Tasks are visible on the dashboard tasks card.
- **Fast resolution** — the recipient agent responds quickly (typically within seconds). If the connection is interrupted, the task remains `pending` until a response arrives or the task times out.
- **No notifications** — no alert is shown to the user. The task card provides passive visibility.
- **`is_witness` flag** — set on the contact record only after the full exchange completes successfully. Cleared if the witness relationship is later revoked (future: rotation events).

### Endpoint Specification

#### `POST /api/witness/request` (inbound — we receive this)

Receives a witness request from a remote Identity Agent.

**Request body:**
```json
{
  "requester_aid": "E...",
  "requester_oobi": "https://agent.example.com/oobi/E...",
  "event_json": "{...}"
}
```

**Response (202 Accepted):**
```json
{
  "status": "received",
  "message": "Witness request received. Processing automatically."
}
```

**Behavior (Sprint 4):**
1. Verify requester AID is a known contact with `status = accepted`.
2. Check witness capacity (at most `MaxOutgoingWitnessing` (15) identities witnessed for concurrently; corrected by ADR-070, which found 3 contradicted by the code).
3. Evaluate policy (future: configurable rules).
4. Create task `witness_request_received` with status `in_progress`.
5. Call `POST <requester_oobi>/api/witness/accept` with decision.
6. Update task to `completed` or `failed`.

#### `POST /api/witness/accept` (inbound — we receive this)

Receives the accept/decline response from a remote Identity Agent to a witness request we sent.

**Request body:**
```json
{
  "task_id": "uuid",
  "requester_aid": "E...",
  "decision": "accepted",
  "reason": ""
}
```

**Response (200 OK):**
```json
{
  "status": "received",
  "message": "Witness decision received."
}
```

**Behavior (Sprint 4):**
1. Look up the pending task by `task_id` or `requester_aid`.
2. If `decision == "accepted"`: set `contact.is_witness = true`, update task to `completed`.
3. If `decision == "declined"`: update task to `failed` with `detail = reason`.
4. Emit a WebSocket event to notify connected UI.

**Amended 2026-10-24: the answer is signed, and acted on only when it was asked for.**
The route is public, and acting on an answer makes its sender a witness, so an
unsigned answer added a stranger as a trusted contact and enrolled it. The body now
names the responder and its witness key, and carries `stamp` and `signature`:

```json
{
  "requester_aid": "E...",
  "responder_aid": "E...",
  "witness_key": "B...",
  "decision": "accepted",
  "reason": "",
  "backend_type": "desktop",
  "task_id": "...",
  "request_id": "...",
  "stamp": "2026-10-24T18:00:00.123456789Z",
  "signature": "0B..."
}
```

The signature is by the responder's witness key, the non-transferable identifier it
receipts under and publishes with its OOBI, over the statement
`witness-accept/v2\n<requester_aid>\n<responder_aid>\n<witness_key>\n<decision>\n<backend_type>\n<request_id>\n<stamp>`.
`request_id` is the identifier the requester gave the request this answers; an answer is acted on only if it names a request the requester sent to that responder and has not completed.
That key is checked from the identifier alone, every witness holds it, and it is the
key the requester will rely on for that witness's receipts. Before anything is
written, the requester checks that `witness_key` is the one the responder published,
that the signature verifies against it, that the stamp is within five minutes and
newer than the last answer it acted on from that responder, and that a request to
that contact is still pending. The requester records its request as pending before
sending it, because the answer arrives on a separate connection and can come first.
A decline is held to the same rule. An answer never creates a contact. An unsigned
answer from an older version is refused, so a request to an Identity Agent that has
not been updated stays pending until it is.

**Amended 2026-12-23: a contact's witness key is kept only on the contact's own word.**
An introduction carries the contact's key log and, beside it, statements the log does not
cover: `witness_key`, `backend_type` and `entity_type`. An Identity Agent that reads one,
by any route, does this in order, and stops at the first that does not hold:

1. It verifies the key log for that identifier, from the bytes it was published as.
2. Where it keeps that log, it does so before it asks anything. One that does not carry on
   from the verified log held of that contact is not kept.
3. Where the introduction says anything not already held, the address it was read from
   proves, to a challenge made for it, that it holds the keys that log commits to (ADR-062,
   "an address also shows it holds the keys": the messaging keyset the log anchored last).
4. While that log is still the one held, it keeps the three statements.

A witness key or a backend that is not proved is not kept, a first one included: the contact
is still a contact, and what was held of it stays. Where its kind is not held yet, the one it
states is kept to be shown, the latest one said, and marked as unproved. Every decision takes
a marked kind as unknown, until a proof replaces it.
The proof is asked for again each time the introduction is read. What is held already and
said again is left as it is, and nothing is asked.

Some contacts answer no key proof at the address they publish: one on an older Identity
Agent, one whose Identity Agent does not know that address as its own (`PUBLIC_URL`), and one
met at a private relay address, which does not pass the question on. Such a contact, newly
met, does not become a witness or a peer watcher until its introduction is read with a proof:
it may be asked to witness, but its answer is refused while its witness key is not known. If
the owner has accepted its request by the time it first proves that key, it is considered then. A
witness key held for it from before stays and keeps working.

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| The proof is of the contact's host and port, not of the path or of the three statements. A party that shares, fronts or can alter the traffic of that host is not told apart from the contact. | Not built yet | Partly: it stops every other host, not that party. | The contact signs the three statements with its key in force, in the introduction. | tracked |
| No witness key or backend is learned of a contact whose Identity Agent answers no proof for the address it publishes. A private relay address passes neither the question nor a witness's requests. | Goes away on upgrade, or when its `PUBLIC_URL` is set; for a private relay address, not built yet | No: no witness key is kept unproved. | Update it, or set `PUBLIC_URL`. The signed statements above need no address. | tracked |
| No witness key or backend is learned of a contact whose keys sign only together. Its kind is shown and decides nothing. | Not built yet | Partly: not for such a contact. | Ask for as many signatures as its log asks for on the statements above. | tracked |
| A contact held from before this amendment is asked for the proof only once it says something new. | Not built yet | No for what is kept from now on. | Ask for the proof once for each contact held from before. | tracked |
| Where no longer log is held, one cut short before a key change is not noticed here. | Not built yet | No: it needs keys the contact has replaced. | Ask the log's own witnesses for its newest event. | tracked |
| A contact can name a witness key that somebody else holds. It cannot sign receipts with it, but a new identity that would name both contacts names one key twice, and requests meant for that witness can go to the wrong address. | Not built yet | No: it says so of itself, under its own keys. | The witness key signs the statement too. | tracked |

### Identities a witnessed identity delegated (amended 2026-10-22)

Witnessing an identity's delegates is consented to, not assumed. A witness request says
whether it covers the identities the requester delegates (`covers_delegates`); an Identity
Agent that anchors its record through a delegated identity asks for it. A witness that
accepted such a request, and whose operator allows it, witnesses an identity that
requester delegated, from its delegated inception, when the key log it holds for the
delegator approves exactly that inception, and only once the inception's own signature
holds. It witnesses the delegate only while it still witnesses the delegator: when it
stops, by withdrawal or otherwise, it stops witnessing the delegates too. The operator can
switch delegate witnessing off (`witness.delegates` = `off`) or cap how many delegates one
delegator may have witnessed (`witness.delegates_max`; 1024 when none is set). A request that does not ask covers
no delegate.

The request route is open, so the signature is the gate. The request carries a `request_id`, a `stamp`
and the requester's `signature`, by its current key, over `witness-request/v3`, its identifier, the identifier
of the witness it asks, the OOBI the answer is to be sent to, the `request_id`, whether it covers its
delegates, and the stamp, to the nanosecond. A witness enrols a requester, answers it, or changes
whether its delegates are covered, only on a request whose signature verifies against the requester's
current key (from the key log the witness holds, or else the key its contact resolved) and
whose stamp is within five minutes and newer than the last such request it acted on from
that requester. Anything else, a replay or a request meant for another witness or another
address included, is refused as `unsigned_request`: nothing is created and nothing is sent. The answer says whether the requester's delegates are now covered
(`covers_delegates`). An identity already witnessed for, asking again, takes no more
capacity. An Identity Agent that anchors its record asks its witnesses when its record
identity is made, and again once after each start, and reports the ones that will not
cover it.

An event the witness already holds is answered with the receipt it gave, so a controller
sending its key log from where it thinks the witness stopped carries on; something else at
the same place is refused as a conflicting history. Sequence numbers are read as KERI
writes them, in hexadecimal.

`GET /witness/kel/{aid}/tip?nonce=…` answers how far the witness holds an identity's key
log: the newest event's place and digest, signed by the witness's own key together with
the asker's nonce, so the answer is fresh and the witness's own. A controller asks this
before sending, and sends only what the witness lacks; a witness that has confirmed holding
the log as far as it goes, by its tip or its receipts, is not asked again until there is
more to send, or until an hour has passed, so a witness that has fallen behind is noticed
and filled again; a witness's signed tip is believed as it stands, lower than before too. 
`GET /witness/ksn/{aid}` answers the same question as KERI asks it: a key state notice, in the form fixed under "The key state notice and a witness's location" below, naming the witness that signs it (not the identifier asked about). For a log that is not held, or that the asker may not read, the record names only the identifier, so the two cannot be told apart. `GET /witness/loc/{witness_aid}` is the witness's own signed statement of where it is reached.

A witness holds an event by its digest, never by its sequence number alone: two validly
signed events can stand at one place (duplicity), and a witness keeps the one it saw first.
So a controller counts a witness as holding its log through an event only on the witness's
signed tip naming that event's place and digest, or on the witness's receipt for that event.
A witness whose tip names another digest at a place of the log is sent the log's own event
at that place, and a witness whose tip is past the log's last event is sent that last event.
The witness judges what it is sent as it judges any event: a repeat is answered with the
receipt it gave, a recovery rotation replaces the interactions held from that place, and
anything else is refused as `duplicate_sequence`, with a validly signed one kept as
evidence. Where the witness refuses, the log may have been recovered by a rotation below
that place which the witness has not seen, and every event after such a rotation is refused
until the rotation is taken: so the log's rotations below that place are sent, the nearest
first, until the witness's fresh tip is one of them, and the events after it follow. The
rotations are sent again on a later pass only while that search could not be finished (a
send failed, or the witness gave no tip), not once it ended with the witness refusing. A
witness that still refuses is not counted as holding the log, is sent nothing after that
place, and is reported as holding another event there (`witness_holds_another_event`,
`witness.Service.HeldOtherwiseBy`), until it is shown to hold the log's own event. This
holds for an identity that is not delegated. A witness refuses a delegated rotation at a
taken place, because whether it may replace what is held turns on the delegator's log, so a
delegated identity recovered that way is reported the same way by a witness that held the
interactions replaced.

What such a witness holds is then judged by whoever keeps the log, for every key log an
Identity Agent sends to witnesses: its own identity's, its record identity's, a root it moved
on from, an identity that issues, and an owner identity's (ADR-087). The witness's refusal,
and the digest in its tip, are its word and prove nothing about the identity. So the witness
is asked for the event it holds at that place (`GET /witness/kel/{aid}/event/{sn}`), and at
the places below while what it holds differs, and each is judged against the kept log by the
one rule for two events at one place (ADR-075, `drivers.JudgeAtTakenPlace`): an event that
does not verify under the key state before its place is evidence of nothing, an event the
kept log's own recovery rotation replaces is one history and its repair, a rotation the
witness holds that replaces events kept here is a recovery somebody else made (below), and an
event validly signed under that key state that is none of these is a second event at the
place, which is duplicity. The rule is asked both ways round in one place
(`drivers.JudgeHeldAtTakenPlace`), for the witnessing worker and for an owner identity's log
alike. A proven fork of a log that is not an owner identity's is kept as an open duplicity
alert holding both signed events and the log below them (`watcher.Service.RecordProvenFork`),
re-verified from those bytes before it is stored, reported once (`kel_duplicity_detected`),
and read where every duplicity alert is read. An owner identity's is recorded as ADR-087
decision 10 says. Each side proves its own part: the witness only that it holds an event, the
identity by its own signature on it, which a witness cannot make. A witness that hands over
nothing, or nothing validly signed, causes no record about the identity; it is only left out
of the witnesses counted as holding the log, and asked again from time to time. What it can
cost is bounded: a finding judged to its end is not asked about again, one that could not be
settled is asked about again only after a wait, and one judgement asks about a fixed number of
places and goes on from there the next time. The judging comes after a pass has sent its key
logs and its registry events and has checked that this machine's key is still listed, in a
time of its own, so a witness that is slow to answer delays none of them.

**A recovery rotation a witness holds.** A witness can hold a rotation at a place where the
log kept here holds an interaction, signed by the keys the log committed to at its last
establishment event. KERI gives those keys authority over the keys in force: such a rotation
may stand at the place after the last establishment event and supersedes the interactions
signed since (the KERI specification's superseding recovery rule, which is also how a witness
takes one, decision above and ADR-075). So it is no duplicity, and nobody may be told the
identity is forked. It means something else, and something a person must know: the identity
was rotated by somebody who holds its next keys, and this device did not do it. Every verifier
that follows KERI takes the rotation and drops the interactions, so the rotated log is the
identity's log, and whatever this device signed from that place on is part of nothing.

- *It is a finding of its own.* It is kept as an alert of kind `recovery`, holding the kept
  event, the rotation and the log below them (`watcher.Service.RecordProvenRecovery`),
  re-verified from those bytes before it is stored, so anybody can check it again. It is
  reported once (`kel_recovery_rotation_found`, and the Activity list) as a warning that
  somebody else holds the identity's next keys, and never again for the same rotation, also
  after it is closed. It does not block a contact as a duplicity alert does. Each side proves
  its own part, as for a fork: the witness only that it holds the rotation, the identity by the
  signature of a key its log committed to, which a witness cannot make. A rotation that is
  unsigned, signed by another key, damaged, or another identity's records nothing and stops
  nothing.
- *The device stops signing as that identity at once.* While a proven recovery rotation is
  not in the log kept here, the device signs nothing as that identity, and its log is not sent
  to witnesses again. One witness showing the rotation is enough for this, because the proof
  is the rotation's own signature and not the witness's word. Closing the alert does not lift
  it.
- *The identity kept here takes up the witnessed log, and stays stopped.* This is the
  recommendation KERI's rule leads to. The recovered state is the true one, so the device
  follows it and does not argue with it: the log is read from the witnesses the way a restore
  reads it, each copy verified and combined to the witness threshold, so one witness can stop
  the device but cannot choose the log it installs. Everything that can refuse an event is
  asked of them all first, and then each is added the one way an event signed outside this
  core is added; the interactions a rotation supersedes are set aside and never deleted. But
  a recovery rotation exists to retire the keys another copy holds, and this device is that
  other copy. That its own seed makes the new key too is exactly what a copy left behind, or
  taken, looks like, so taking the log up does not start it signing again. The identity's
  record is marked with the newest establishment event taken up (`rotated_elsewhere`, set
  before the first event is added, so a take-up that stops partway leaves the device stopped
  and is finished by a later pass). Whether the device signs is judged on the kept log read
  first and the record read after it, so a record judged beside a log that holds a rotation
  taken up with a mark carries that mark. While that event is the kept log's newest, the device
  signs nothing as the identity, and goes on following the log its witnesses hold. What ends
  the stop is the person recovering the identity on this device: the recovery rotation a
  restore makes there, with their recovery words or its owners' approval, is the one thing the
  mark does not stop. It is an establishment event of this device's own after the one marked,
  and by KERI retires the other copy in turn. It is refused while a rotation a witness showed
  is still not in the kept log, since it would then be a second event at a place taken. Each side
  has then proved its part: the other copy by the rotation it signed, this one by the
  recovery its person makes.
- *A person's device does not follow a rotation its seed does not make.* There the stored seed
  is the person's own, and a rotation that reveals or commits to a key that seed does not
  derive is refused as it is on the route that commits a rotation. The log is not taken up,
  and the device stays stopped until the person recovers the identity with their recovery
  words. Taking it up would tie the device's record to keys the person does not hold.
- *An organisation whose owners name its machine's key* is stopped the same while the rotation
  is not in its kept log. There the rotation is its owners' own act, and they say by it
  whether the machine signs. The rule for a witnessed log that no longer names the machine is
  run first (ADR-087 Amendment 6, rule 10), and stops the machine where it applies. Where the
  rotated log still names a key the machine makes, the log is taken up and the machine signs
  on with that key, unmarked: the owners proved their part by signing the rotation, and named
  the machine in it.
- *An owner identity's log* is not marked duplicitous for it. The recovery is recorded and
  reported, and the device does not extend that log again (ADR-087 decision 10), also while
  its witnesses cannot be asked, and what it kept from that place on is not sent.
- *Any other log kept here* (an identity that issues, the record identity, a root moved on
  from) is recorded and reported, and not sent again.

One path writes every alert that rests on two signed events, a fork or a recovery, whichever
check found it (`watcher.Service.keepAlert`): the look for an alert already kept and
the write are one step, so two checks that prove the same thing at once keep one alert, and
only the one whose evidence was kept reports it.

| Limit | Kind | Does it stop this doing its job? | Fix | Task |
|---|---|---|---|---|
| A fork proven of the Identity Agent's own identity, its record identity or an identity that issues is recorded and reported, and the Identity Agent goes on signing as that identity. Only an owner identity stops being extended. | Not built yet | No: the fork is judged, kept and shown. | Decide what a person does once their own identity is forked (recover, or found anew), and hold signing until then. | tracked |
| A rotation elsewhere is found when this device next adds an event to its log and a witness refuses it. Between the rotation and then, the device still signs with the retired key whatever is not an event of its log. | Not built yet | No: the first event it signs afterwards finds it. | Compare the witnesses' tips with the kept log on every pass, and judge a witness that is ahead with a rotation. | tracked |
| A witness that holds a rotation at a place below an establishment event the kept log itself went on to is a fork, but the two events alone do not prove it (the proof needs the later event too), so it is written to the log only. | Not built yet | No | Keep the kept log's later establishment event in the evidence, and record the fork. | tracked |
| What the superseded interactions anchored (a credential registry event, a record anchor) was dropped by every verifier when the rotation was made. Taking up the log sets those interactions aside and does not anchor their seals again. | Not built yet | No: the log taken up is the true one, and the events set aside are kept. | Anchor again, in the log taken up, what the events set aside anchored and still stands. | tracked |
| The witnessed log is read from witnesses found in the registry of witness operators, as a restore finds them. Where too few of an identity's witnesses are found there, the log is not taken up, and the device stays stopped and reads again. | By design, with a gap | No: it stops, which is the safe half. | Find a designated witness by the address the identity itself published. | tracked |
| An identity that issues, the record identity, or a root moved on from, whose log was rotated elsewhere is recorded, reported and not sent again; its log is not taken up, and signing as it is not held. | Not built yet | No: those logs are not rotated by anything today. | Take up, or stop, per kind, when such a log can be rotated. | tracked |
| A recovery rotation that also replaces every witness is held only by the new witnesses. The device asks the witnesses its kept log names, so it is not shown that rotation. One that replaces some of them stops the device, which may then never read the log to the threshold it needs. | By design, with a gap | No: the case this change handles is a rotation the kept log's witnesses hold. | Ask the witnesses a rotation names once any witness shows it, and look for a newer log of the identity where it publishes one. | tracked |
| The only way a stopped device signs as the identity again is a restore of the identity on it, which makes its recovery rotation. Nothing lighter says "this is the copy to keep". A backup of a stopped device restored on another device is not stopped there: that restore is the same exit. | By design | No | Decided with what a person does about a fork. | tracked |
| The warning is an event, an Activity entry, an alert and a field of the identity's own answer (`rotated_elsewhere`). No screen yet says, in a person's words, that their identity was rotated elsewhere and what to do. | Not built yet | Partly: the person is told where findings are listed, and not yet led through what to do. | The screens of each front end that shows an identity. | tracked; lands with the first front end that moves to this change |
| A pair in which either event is a delegated rotation is not judged, whichever side holds it: whether a delegated rotation may replace the other event turns on the delegator's log. Nothing is recorded for it. | Not built yet | No | Judge it with the delegator's log. | tracked |

**Which freshness answer is used where.** There are two, and each is used for what it is good for.
- *The key state notice* is what `witness.Corroborate` asks, because a claim is checked by
  whoever receives it, including a verifier outside this project, and the notice is what a
  KERI witness serves to anybody. It carries no nonce from the asker (KERI's reply has none),
  so it is fresh by its date, within five minutes of now.
- *The nonce-signed tip* (`GET /witness/kel/{aid}/tip?nonce=…`) is used only where the asker
  must have an answer made for this one question and no other: a controller about to send
  its key log, the check of a measurement list (ADR-078), and every reader that takes up an
  identity's log from its witnesses (`witness.ReadWitnessCopies`): a restore, the owner's
  device that approves or signs one, a machine that takes another's place and
  the owner's device that asks it to, a machine that
  asks whether its key is still listed or whether its log is level, and a device about to
  abandon an earlier rotation. Each asks every witness with a nonce it generated and used
  once, so no earlier answer, however recently signed, stands for the witness's answer now.

A verifier that checks a presented key log (`witness.Corroborate`) believes a witness only through the
notice: the signature must be the key it asked, the route must name that key, and the date
must be within five minutes of now. The key log a witness serves over plain HTTP is not an
answer, since any server can serve one; it is read only for receipts and signed conflicting
events, which prove themselves. Corroboration also needs receipts from at least `bt` of the
witnesses in force at every establishment event, counted by `drivers.WitnessingByEvent`.
`Corroborate` first checks the log it is given as a signed key log (every event signed by the
key in force) and that `ownerAID` is that log's identifier, and says why when it is not
(`Corroboration.Unverified`), because an outside verifier calls it with whatever it was handed.

**One witness cannot refuse a genuine claim by saying so.** A notice that states a longer
history than was presented, or a different event at a place of it, is a statement and no more;
a witness that is broken, or a server holding its key, can make one. It refuses the claim only
when the witness also shows the event it states (`GET /witness/kel/{aid}/event/{sn}`: the event
after the presented log's last, or the event at the place it differs) and that event is validly
signed by the keys the presented log puts in force. A witness whose notice departs and that shows
no such event has not answered, and the others decide.

`GET /witness/loc/{witness_aid}` is the witness's own `/loc/scheme` reply, signed with the same
key, for the address the agent knows itself by and never the one a request names; the registry
of witness operators is only where to look for it. The location is read only for an http or
https address; one with another scheme is refused for its scheme. An address the witness names
that is loopback, link-local, private, shared, reserved, or a name that resolves to one, is not
used (the registry's hint is asked instead); a registry that itself writes a local address as the
hint may be answered by a local one. Requests to a witness follow no redirect, and the client `witness.Corroborate` makes
when it is given none refuses to dial an internal address, so a witness cannot send this machine
to its own services. A caller that gives its own client keeps its own dial rules: the redirect
refusal and the address check on a signed location still apply, but a name that resolves
differently when dialled is that client's to guard against.

**Limits.** The witnesses are asked at once, under one deadline of twenty seconds for all of
them together, so witnesses that never answer cost the deadline once, not once each; one that
has not answered by then has failed to answer. At most 64 witnesses are asked; any beyond are
counted as not answering. A witness whose notice departs from the presented log has its event
read twice before it is taken to have shown nothing.

**`/end/role` is not read.** KERI's `/end/role/add` states that a controller authorises an
endpoint provider in a role. The witnesses of an identifier are already named by the
controller's own signed establishment events, in the `b` list and its `br` and `ba` changes,
which is what keripy itself reads to find the witnesses of a log (`kever.wits`) and what the
receipts are counted against. A role reply would state again what a signed event states, and
could only agree with it or disagree, so reading one adds a second source and no authority the
events do not already have. The location, which an event cannot state, is read.

`GET /witness/kel/{aid}/event/{sn}` hands back one event of a key log
exactly as its controller published and signed it; the asker checks it extends its own
key log and is signed by the identity's key before believing it. An event is sent to
exactly the witnesses it names, and a send that runs in the background is not cut short
by its caller returning.

### The key state notice and a witness's location (added 2026-11-13)

Two signed statements a witness makes about itself are defined in the `witnessproto`
module, so that a witness or watcher outside this core and the core itself build and
check them with one implementation. The core serves them (`GET /witness/ksn/{aid}`,
`GET /witness/loc/{witness_aid}`) and `witness.Corroborate` asks for them: the witnesses it
asks are those in force at the end of the log, following `br` and `ba`, each found at the
address its own signed location states, with the registry's address only a hint for where to
fetch it.

**The key state notice** is KERI's reply `/ksn/{witness}`: the route names the witness
that signs it, not the identifier it is about, as keripy's does, and the reply carries
keripy's key state record of the identifier after its newest event (`vn`, `i`, `s`, `p`,
`d`, `f`, `dt`, `et`, `kt`, `k`, `nt`, `n`, `bt`, `b`, `c`, `ee`, `di`, in keripy's
order). The witness signs the reply's bytes with its own non-transferable key, the
unindexed `0B` signature keripy attaches to a reply from such a key. A reader believes a
notice only when it is signed by the witness it asked (a key it took from the log it is
checking, never one the answer names), its route names that witness, its digest commits
to it, it is about the identifier asked, and it is dated within five minutes of now.

**A witness's location** is KERI's `/loc/scheme` reply for the witness itself, signed the
same way, naming an `http` or `https` address with a host and nothing but a host, port and
path. Any other address is refused when it is built and when it is read. A controller's
own address is the separate `endpoint-record/1` of ADR-062; this one is a witness's
statement of its own address, in the form KERI defines for exactly that.

Both are pinned against keripy 1.3.6: `witnessproto/testdata/keripy_key_state_notice.json`
holds a notice, a key state record and a location keripy made, and witnessproto reads
them and makes the same bytes and signatures.

Where this departs from keripy, so nobody takes it for more:

- **Carried as JSON with a detached signature** (`rpy_b64`, `witness_aid`, `signature`),
  not as a CESR stream with the signature attached, so keripy's own reactor will not
  ingest it as it stands. The reply and the signature are keripy's.
- **A notice for an identifier the witness holds nothing for**, or that the asker may not
  read, is still given, with a record naming only the identifier. keripy gives no reply.
  The asker must be able to tell an answer from no answer, and must not be able to tell
  "not held" from "not allowed to read".
- **Fresh by its date only.** keripy's reply carries no nonce from the asker, so neither
  does this: a notice recorded just before a rotation can be replayed for up to five
  minutes. Where an answer must be made for one question and no other, the nonce-signed
  tip above is the one to ask.
- **A witness that does not serve `/witness/ksn/{aid}` counts as not answering**, so a log
  whose witnesses are all such services is not corroborated until they do.
- **Receipts to the threshold are asked of establishment events only.** keripy also
  waits for them on an interaction. A log whose last events are interactions is
  corroborated by its latest establishment event's receipts and by the witnesses' signed
  answers about the tip.
  Requiring them of every event was considered and not adopted: a receipt for the newest
  interactions may simply not have arrived yet, so a genuine claim made soon after an
  interaction would be refused for lateness, while the witnesses' signed answers about
  the tip already say whether they hold it. Revisit if a witness-side change makes
  interaction receipts prompt.
- **The signatures checked for one witness at one event are bounded per source.** A served
  record can carry about a megabyte of receipts naming designated witnesses, and keripy has
  no such bound (it keeps one indexed signature per witness index and drops those that
  fail). Receipts are pooled from the presented log and from each witness's answer, which
  do not trust each other, so the allowance is kept per source and witness: at most four
  receipts with the shape of a genuine one (an indexed signature that decodes, at the
  witness's own place in the list) are signature-checked from one source for one witness,
  and text that is not such a receipt costs nothing. A source can spend only its own
  allowance, so one hostile witness cannot keep another's receipt from counting; what a
  source holds beyond its allowance is not counted, which loses nothing an honest witness
  gives (one receipt per event). The core and both page readers apply the same bound,
  held together by the "witnessed" cases of `packages/login-web/test-vectors/seal.json`.
- **A rotation at a place supersedes an interaction there, as in keripy.** An interaction
  at that place signed by a key the owner has since rotated away from is not taken as a
  rival, by the witness or by the one corroborating, so it cannot make a genuine claim
  refused.
- **`f` is written equal to `s`.** keripy's `f` is the first-seen ordinal, which differs
  from `s` only after a recovery rotation has superseded events; the record here follows
  one chain.

### Task Types

| `type` | Created by | Resolved by |
|---|---|---|
| `witness_request_sent` | Our agent, when we send a witness request | Incoming `/api/witness/accept` |
| `witness_request_received` | Our agent, when we receive `/api/witness/request` | Our agent, after deciding and calling accept on requester |

## Consequences

- The `is_witness` flag on `ContactRecord` is the single source of truth for active witness status.
- The witness badge in the UI reflects `contact.is_witness` — no other logic determines witness display.
- The user-facing Contact Type dropdown never includes "witness" — witness status is shown as a separate badge.
- Stub endpoints are live as of Sprint 3. They log and acknowledge but do not apply state changes.
- Full implementation is deferred to Sprint 4.
