# ADR-087: An Owner's Key Log Anchors the Identity Agent It Founds

**Status:** Accepted (2026-11-20)
**Date:** 2026-11-19
**Deciders:** Rob Andersen
**Amended:** 2026-11-30 — A prepared founding expires after 24 hours, its keys are destroyed by erasing a founding salt that every key of M is derived through, an exchange is defined and the answer about it is signed, and a break-glass new root names a fresh owner identity (see Amendment 1)
**Amended:** 2026-11-30 — An owner identity given up while its machine could not be reached signs owner requests for that machine alone, where its device later completes the founding itself (see Amendment 2)
**Amended:** 2026-12-07 — An organisation's owners alone change its keys and its owners; its machine signs its daily work (see Amendment 6)
**Amends:** ADR-032 (an identity can name who owns it, from its first event): what "owned" means to a verifier; ADR-036 (a computer you pair with does not publish who you are): one sentence of "What this costs" and one of decision 4; ADR-038 (who claims a machine is not who owns what it founds): which identity anchors, and that the owner's proof is kept. Each is named in "What this amends".
**Builds on:** ADR-031 (who witnesses what), ADR-032, ADR-034 (an instance is told who may claim it), ADR-036, ADR-038, ADR-061 (every key event is signed before it is added), ADR-062 (an address is believed only when its owner signed it), ADR-070 (witness classes and valid receipts), ADR-075 (a contact is refused on proof of duplicity)

---

## Context

An Identity Agent that runs on a machine founds its own root identity and names a pairwise owner identity in its inception event (ADR-036, ADR-038). The name is an owner seal: an event seal in an establishment event (ADR-032).

That seal points one way. The machine names its owner. Nothing shows the owner agreed.

Anybody can therefore found a look-alike: an Identity Agent of their own whose inception names somebody else's owner identity. The owner identifier is public, because the real machine's inception publishes it. A look-alike's key log verifies, and it names the right owner.

A device that still holds its own record of the machines it founded is not fooled, because it compares against the record. A device that has lost that record has only the logs to go on, and from the logs the real machine and the look-alike are the same.

What a look-alike gains if a device treats the owner seal as proof:

- It can be chosen as the place the owner's backups are sent, or as the default target of the owner's signed requests.
- A grant issued to it carries the owner's genuine signature. A party that checks that grant later, offline, accepts it.

ADR-036 removed KERI delegation from pairing, for good reasons, and recorded the price: "Nobody outside can verify who owns the computer." This record buys that back without bringing delegation back.

**Threat boundary.** The attacker can run any software, found any identity, hold any old copy of any public log, and reach the owner's device over the network. The machine being founded may itself be hostile. The attacker does not hold the owner identity's key. A compromised owner device is out of scope.

**What the proof says, and what it does not.** It says that the holder of an owner identity's key agreed to own one exact Identity Agent, at one exact event. It is a statement at a point in a log. Whether it still holds is a question about the latest state of both logs (decisions 3 and 4). It says nothing about which person holds that key.

## Decision

Below, **M** is the identifier of an Identity Agent on a machine, and **X** is a pairwise owner identity held by the owner's device.

1. **Owned is proved from two logs, never one.** M is owned by X when both of these hold:
   - an establishment event **E** of M's key log carries the owner seal naming X (ADR-032, unchanged);
   - X's own key log carries an **event seal** of E in the `a` field of an **interaction event**: `{"i": M, "s": <E's sequence number, lowercase hex>, "d": <E's SAID>}`.

   For the owner named at founding, E is M's inception, so the seal is `{"i": M, "s": "0", "d": M}`. The owner seal alone means **named, not owned**.

2. **This is KERI's event seal, and it is not delegation.** M stays its own root. X does not approve M's rotations, and M can change hands (decision 9). ADR-036's two ceremonies stand as written.
   - A delegation approval has the same seal shape, so the two are told apart by what is sealed, checked on the whole of M's log and not on one event: M's inception is an `icp`, no event of M names a delegator, and E carries an owner seal naming the identity whose log holds the anchor. A log that begins with a delegated inception can never be owned in this sense.
   - The anchor is written only in an interaction event of X, one anchor to an event. This is a rule of this record, not of KERI: an event seal in an establishment event of an identity is already read as that identity's owner seal (ADR-032), so an anchor there would be read the other way round.

3. **How a verifier checks it.** A verifier needs both logs as signed bytes. It does all of the following, and a seal that merely matches is not enough.
   1. M's log verifies in full as KERI requires: the identifier is the digest of the inception, each event follows the one before by sequence number and prior digest, each is signed to the threshold of the key state in force, and each rotation reveals the keys the previous establishment event committed to (ADR-061 section 2). M's log passes the test of decision 2.
   2. E is the establishment event in which X entered M's owner set, and X is in the owner set in force at **every** establishment event of M from E to the latest. The owner set in force at an event is the one named by the latest establishment event, at or before it, that carries owner seals: a rotation that carries none leaves the set as it was. An owner that left and came back is owned only from the event where it came back, and needs an anchor of that event.
   3. E is an event of the log just verified. Two establishment events of M at one place are duplicity (step 7), and no recovery replaces one.
   4. X's log verifies in full, the same way.
   5. An interaction event that still stands in X's log seals E exactly: identifier, sequence number and digest all equal. A recovery rotation of X that removes that interaction removes the anchor.
   6. That anchor is the first anchor in X's log, or names the same M as the first (decision 8). An anchor, for this count, is an event seal in an interaction event of X whose sealed event is an establishment event that carries an owner seal naming X.
   7. Neither log is proven duplicitous at any place, judged as ADR-075 judges any log.
   8. The anchoring event and E each carry valid witness receipts (ADR-070) to the threshold their own log names.

   Steps 1 to 7 passing is **anchored**. Step 8 passing as well, on logs the verifier took from the witnesses each log names and not only from the party being checked, is **confirmed**. A verifier reports which, and never reports "confirmed" without both.

4. **How fresh the logs must be.** An old copy of a log verifies for ever, so a proof built on old copies shows what was once true.
   - **Confirmed** needs each log's latest state as its own witnesses hold it, asked for by the verifier.
   - A copy of X's log handed over by the machine, or a copy of either log handed over by the party being checked, can prove **anchored** and no more. Only the holder of X's key can sign X's events, so such a copy cannot invent an anchor. It can hide a later event that removed one.
   - An owner identity or a machine that names no witnesses can be anchored and never confirmed. A verifier that kept an earlier copy judges any later copy against it (ADR-075). The owner's device says so when it anchors such a machine.
   - The machine keeps the owner log it verified at founding and serves it beside its own, so the proof can be found again after the owner's device loses its store. That copy is a starting point for the checks above and is not their end.

5. **An address is the machine only when it proves it holds M's key.** Two valid logs can be copied and served by anybody. Before an owner's device treats whatever answers at an address as M, that party signs a fresh challenge under M's key state in force (ADR-062).

6. **Founding is prepare, anchor, commit.** An honest machine never founds an identity that is not yet anchored.
   1. **Prepare.** The machine fixes its witnesses, builds its inception event (keys, witnesses, the owner seal naming X), signs it, and returns the exact bytes, the signature and M. It adds nothing to any log.
   2. **Check.** The owner's device verifies the prepared event in full, as a verifier later will:
      - the digest gives M, the sequence number is 0 and there is no prior event;
      - it is an `icp` and names no delegator;
      - the first key is the one the machine offered (and, on sealed hardware, the one its attestation covers), the next-key digest matches, and the signature is by that key;
      - the owner set is exactly X, with no other owner and no other seal;
      - the witnesses and their threshold are ones the device accepts;
      - X's log anchors nothing yet, or already seals exactly these bytes (a founding being resumed).
   3. **Anchor.** The device appends the interaction event of decision 1 to X's log, signs it, keeps it, and sends it to X's witnesses.
   4. **Commit.** The device presents X's log. The machine founds only if that log verifies and anchors the prepared bytes, and it commits those exact bytes.

   These are the promises of an honest device and an honest machine. A hostile machine holds its own keys and can publish the inception it prepared whenever it likes. What it cannot do is obtain an anchor for any event the device did not check in full (decision 7 covers what a kept anchor is worth).

7. **Both sides keep the founding, a retry changes nothing, and an anchored owner identity is never used for another machine.**
   - Each side writes down what it is about to do before it does it. The machine keeps the prepared bytes, where its founding keys are derived from, and the exchange they belong to. The device keeps the bytes it checked and the anchor it signed. Both survive a restart, and every step carries the exchange's identifier.
   - Prepare returns the same bytes when asked again. Anchor writes nothing when X's log already seals those bytes. Commit, asked again after it succeeded, answers with the founded identity. Only one writer extends X's log at a time.
   - **A lost answer is not a failed founding.** When the device does not hear the result of a commit, it asks the machine what became of the exchange and sends the commit again. It gives up only when the machine answers that the prepared founding expired, or when the person abandons the attempt.
   - A prepared founding that is never committed expires, and an honest machine destroys its keys.
   - **Once X has anchored, X belongs to that M for good**, whether or not the founding completed. If the device gives the attempt up, it records that X was given up and for which M, mints a fresh owner identity for the next attempt, and never again anchors or signs an owner request as X. It may still sign, as X, the claim a machine was told to expect from X. A machine that later publishes the event X anchored is, truthfully, a machine X agreed to own. It gains an owner that signs nothing.
   - Where the machine was already told which identity may claim it (ADR-034), that claim stays as it is, and the fresh identity is supplied as the separate founding owner of ADR-038.

8. **One owner identity owns one Identity Agent.**
   - A device never writes an anchor naming a second Identity Agent in an owner log that already names one. It may anchor later events of the same M (decision 9).
   - A verifier reads X's log in order. The first Identity Agent anchored there is the only one X can own. A later anchor that names a different one is reported as named, not owned.
   - Two different interaction events at one place in X's log are duplicity (decision 10).

9. **A later owner always anchors, and an anchor is made again when a recovery removes it.**
   - An owner that enters M's owner set by a rotation anchors that rotation in its own log, exactly as decision 1 states. A signature given in the ceremony that made the rotation is not a substitute. The ceremony that adds an owner includes this step, so no owner can be added that cannot anchor.
   - An owner carried over from the previous set does not anchor again. Its earlier anchor stands.
   - An owner is no longer an owner when a later establishment event of M leaves it out. Its old anchor stays in its log and means "agreed at that event".
   - Several owners each anchor in their own log.
   - **After a recovery rotation of X** that removes an anchoring interaction, the device anchors again in a new interaction event. Until then the machine is named, not owned, and the device offers the step. M's side needs no such rule: E is an establishment event, and a recovery replaces only interactions (ADR-075).

10. **Two events at one place in an owner's log are settled by KERI's duplicity rules, and nothing new.**
    - Before it appends, the device continues from its own kept copy of X's log, checked against the tip X's witnesses hold when they answer. With no kept copy it continues from the witnesses' copy. It never continues from a copy the machine supplied, and with neither its own copy nor an answer from the witnesses it does not anchor.
    - It reserves the place before it signs, and never signs a second digest at a reserved place (ADR-061 section 4).
    - Two validly signed interaction events at one place are proven duplicity under ADR-075. A verifier shown that proof treats no machine as owned by X.
    - **The way back does not depend on X's log.** The machine obeys the owner key sealed in it at founding. The device mints a fresh owner identity, and a rotation of M, asked for under the old key, puts the fresh identity in M's owner set and leaves X out. The fresh identity anchors that rotation. That request is the only thing the device signs as X once X's log is duplicitous, and X is not used again. The device picks M for it from its own record of M, kept from the founding or rebuilt by the check in "The way out" before the duplicity, and the party at the address proves it holds M's key (decision 5). A device that has lost that record as well founds the Identity Agent again.
    - Where an owner identity can rotate, KERI's recovery rotation followed by a new anchor (decision 9) is a second way back. This record does not rely on it.

11. **Which identity anchors.** The identity named in the owner seal anchors. Where a founding request names a separate founding owner (ADR-038), that identity anchors and the claiming identity does not. The machine checks the founding owner's proof and its anchor before it founds, in every case.

12. **Witness receipts are chased, not hoped for.** An event sent to witnesses that is not receipted is kept in a queue and sent again until it is, across restarts. A founding or an anchor made with no network is anchored at once and becomes confirmed when the queue drains.

13. **The kind of Identity Agent is stored when the owner identity is minted.** What X was minted to own (a person's paired machine, an organisation's Identity Agent, and so on) cannot be read from either log. It is recorded with X and its derivation index at mint time (ADR-036 decision 4), so a record rebuilt later does not have to guess it.

14. **A machine that is named but not anchored is not treated as owned.** An owner's device:
    - does not answer "this is my Identity Agent" for it, to a person or to software;
    - does not sign an owner request for it, except the one rotation request of decision 10;
    - does not choose it as a backup destination or a default target.

    No answer built on the owner seal alone is ever given. There is no allowance for an Identity Agent founded before this rule: it has no anchor and cannot get one, because nothing proves afterwards that the owner founded it. It is founded again (see "Alternatives rejected").

## The way out

A person must never be locked out of a machine they founded under this rule. The rule refuses on the owner's device only, the refusal says why, and each cause has an exit.

**What a refusal is.** When the proof fails or cannot be completed, the device refuses to sign and refuses to answer "owned". It says which of these it found: named but not anchored, duplicity, an anchor removed by a recovery, or a log that could not be checked. A refusal changes nothing on the device or the machine, and deletes nothing.

**The exits:**

- **The device lost its record of a machine, or lost its whole store.** Nothing has to be claimed again, because the proof is in the logs and not in the record. For the machine in front of it, the device reads X from the machine's owner seal and takes X's log from X's witnesses, or from the machine as a starting point. It then finds X among its own: it derives the keys of its owner identities from its seed, index by index up to a bound the implementation states, and looks for the key X's inception names. (The seed gives keys, not identifiers, because an identifier also depends on the witnesses chosen at minting.) With X found, it checks both logs as decisions 3 to 5 require. A machine that X's log anchors is owned, with no ceremony. The kind of Identity Agent, which no log carries (decision 13), is asked of the person.
- **A restored device has also lost the mark that an owner identity was given up** (decision 7). A machine such an identity anchored is one the device checked in full before it anchored, so finding it owned again is accepted.
- **A recovery removed the anchor.** The device anchors again (decision 9).
- **The owner log is duplicitous.** A fresh owner identity replaces X by a rotation of the machine (decision 10).
- **Witnesses cannot be reached.** The device's own kept copy of X's log is enough for the device's own decision, at the device's own risk, and confirmation follows when the queue drains.
- **A founding was interrupted.** It resumes (decision 7).
- **The machine was founded before this rule.** It is named and can never be anchored. It is founded again, and its data is moved first or stays behind (see "What existing deployments must do").

**No "sign anyway" switch exists.** It is the one button a look-alike needs the person to press.

## What ships together

Decisions 1 to 14 and the exits above ship as one release, with **the check a third party can run**: the credential check takes the owner's log, requires decision 3, says whether the result is anchored or confirmed, and reports a credential from a named-but-not-anchored issuer as exactly that.

**Later, and not decided here:** rotation of owner identities, and an owner's signed statement that it no longer claims a machine.

## What this amends

1. **ADR-036**, "What this costs": *"Nobody outside can verify who owns the computer."* A party that knows M can now verify that pairwise X agreed to own it. X still means nothing anywhere else, and the root identifier still appears in nothing a machine publishes.
2. **ADR-032**, "Consequences": *"Ownership is verifiable by anyone, from the log, without trusting the machine the identity runs on."* From the identity's own log a verifier learns who is **named**. Ownership needs the owner's log as well (decision 3).
3. **ADR-038**, decision 3. The owner's proof was a signature checked once and then discarded. It is now also an anchor that is kept. Decision 11 fixes which identity makes it. Its sentence that an owner named at inception "can never be replaced" is read with ADR-032: the owner set changes by a rotation, which decision 10 relies on.
4. **ADR-036**, decision 4, and the same statement in ADR-038, "What this costs": an owner identity whose index was lost "can never be re-derived". Its index can be found again by the search in "The way out", for an owner identity the device is shown.

## What existing deployments must do

- **An Identity Agent founded before this rule is founded again under it,** and its data is moved by its owner before the owner's device is updated. Nothing carries an old founding over.
- **An owner's device and a machine update together** before a machine can be founded: the device to anchor, the machine to prepare. On sealed hardware that is a new image whose measurement must be accepted before it can be used.
- **An implementation whose founding request names a separate founding owner** must have that identity anchor.
- **A verifier** must stop reading an owner seal as ownership.

## Consequences

- **The owner identity's witness learns which machine it owns.** The anchor is a plain event seal, so X's witness, and anybody who resolves X, reads M. Anybody who knows M could already read X. Nothing names the root. Several owners of one machine are joined to each other through M, as its owner set already joins them. This disclosure is accepted.
- An anchor cannot be withdrawn by itself. It stops counting when M leaves X out of its owner set, when a recovery removes it, or when X's log is proven duplicitous. An owner's own signed statement that it no longer claims a machine is later work.
- An owner's device must be able to extend an owner identity's log after a restart: hold the log, find the key from the stored derivation index, and serve one copy of the log, not a snapshot taken at minting.
- Founding gains a step and a durable record on both sides. `POST /api/pairing/complete` founds only on an anchored owner log, and a prepare route is added before it. `POST /api/machines/owner/sign` refuses an Identity Agent the owner identity's log does not anchor.
- The following are fixed by test vectors that an independent KERI implementation reads: the seal and the two-log check, a look-alike, a delegation approval offered as an anchor, an old copy of a log that hides a removal, an owner that left and came back, an anchor removed by a recovery rotation of the owner identity, a second machine anchored in one owner log, a duplicitous owner log, and every point at which a founding can be interrupted.

## Is this the permanent answer?

- **Not a stopgap.** The proof lives in key logs, survives key rotation, and is checked by anybody from signed bytes. Nothing is trusted because a device says so.
- **The protocol already had the parts.** Key logs, the owner seal, witnesses and receipts, and the duplicity proof of ADR-075.
- **Standard mechanisms.** A KERI event seal in an interaction event, witness receipts, first-seen and duplicity, and recovery rotation. No new seal shape and no new arbiter.
- **What it rests on.** "Confirmed" rests on the witnesses each log names, as every confirmed statement in KERI does. Finding a machine again after a device is restored rests on the device's seed, as everything the device signs does.

## Alternatives rejected

- **KERI delegation.** It names the delegator in the machine's own events, gives the owner's device a veto over the machine's rotations, and cannot change hands (ADR-036).
- **A tag or a new seal shape that marks an ownership anchor.** It would not be the KERI event seal, and standard tooling would not read it. What is sealed already tells the two apart (decision 2).
- **A blinded digest in place of the plain seal.** It would hide M from X's witness. It is not the KERI event seal either, and M's inception already publishes X.
- **Found, then anchor.** A device that stops in between leaves a founded, un-anchored machine for good.
- **Using an owner identity again after it anchored a founding that did not complete.** Nobody can prove afterwards that the first machine was never founded.
- **A signature from the ownership ceremony in place of a later owner's anchor.** It is not in the owner's log, so it cannot be found, ordered or checked for duplicity there.
- **Claiming again a machine founded before this rule.** Every way to do it either trusts the one-way owner seal for a while, which is the look-alike's path, or needs evidence a lost record cannot supply (a signed request the machine kept, sealed-hardware evidence, a person at its screen), each weaker than founding. No deployment depends on an old founding, so the rule starts clean.
- **A register of claimed machines kept by a service, or a count of watchers that agree.** KERI settles this by evidence, not by a vote or a third party's list.

## Amendment 1 (2026-11-30): what an exchange is, how long a prepared founding lasts, and how its keys are destroyed

**Status:** Accepted. **Amends:** decision 7. ADR-061 sections 1 and 6 (derivation paths), section
5 (what the founding anchors) and section 3 (break-glass owners). One sentence of ADR-029.
**Relates to:** ADR-034 Amendment 1 (what a machine keeps across a restart), ADR-038 Amendment 2
(what the request to prepare signs, and the text form used below).

### What changes

Decision 7 leaves three things for a builder to invent: what an exchange is, how long a prepared
founding lasts, and how a machine destroys keys it derives from its root seed.

### Decision

1. **An exchange is one attempt to found, from offer to commit.**
   - At its offer the machine mints an exchange identifier (32 random bytes, as unpadded base64url)
     and a founding salt (32 random bytes, item 4). The offer asked for again returns the same
     identifier. Prepare, commit and cancel carry it, and the claimer signs it.
   - A machine holds one exchange at a time. On a machine told whom to expect, only that claimer
     can prepare. On a computer showing a pairing code, whoever scans first holds it, so the person
     at that computer's own screen may cancel a prepared founding there.
   - Of an exchange that expired or was cancelled the machine keeps only its identifier, its
     state, and that its derivation index was used. After commit the machine keeps the exchange's
     identifier and state, so status answers committed.

2. **Asking what became of an exchange needs no signature. The answer is signed.**
   - The device sends the exchange identifier and a fresh random nonce. The machine answers with
     one of: offered; prepared; committed; expired, which is also the answer after a cancellation;
     or unknown, for an identifier it does not hold. Unknown is never expired, so it cannot be
     taken for one.
   - The machine signs
     `{"exchange_id":"…","expires_at":"…","identifier":"…","nonce":"…","role":"founding_status","state":"…"}`
     with the backup signing key of its offer: the key the claimer signed as
     `machine_backup_signing_key`, which on sealed hardware the attestation also covers. It is
     derived from the root seed and exists before founding. Elsewhere it is trusted as the offered
     key is, through the channel that carried the offer. `identifier` is M once committed, and
     `expires_at` is the expiry once prepared (UTC, RFC 3339, to the second); each is the empty
     string otherwise.
   - The answer tells only what the machine tells anybody who can reach it: whether it is being
     founded, and M once founded, which M's published key log carries.
   - The device gives X up on "expired" only when that signature checks. On any other answer it
     keeps asking. With no signed answer it keeps asking, shows the person that the machine cannot
     be reached and when the founding expires, and gives up only if the person abandons the attempt.
     A forged or missing answer can only delay. A "committed" answer is still checked: the device
     compares M with the bytes it checked and runs decision 5. M's inception found at the witnesses
     the prepared event names is a second way to learn that a founding committed.
   - The record that X was given up names M. If M turns out to have been committed, X owns it as
     decision 7 says, and the record forbids X for every other Identity Agent.

3. **A prepared founding expires 24 hours after it was prepared.** That is long enough for a
   person to finish on a slow day and to ride out a witness outage, and short enough that an
   abandoned machine does not stay half-founded.
   - The machine returns the expiry with the prepared event, and the same expiry when the same
     prepare is repeated. A prepare repeated after expiry is answered as expired.
   - The machine answers "expired" only after it has written the exchange's end and erased its
     salt and prepared event in its store. An exchange answered as expired is never committed,
     whatever the clock later reads.
   - A commit of an exchange still prepared after that time is refused. A commit of an exchange
     already committed is answered with M whenever it arrives.
   - The owner log presented at commit must be the log verified at prepare, or that log extended,
     or it is refused (ADR-075). Its anchor need not yet be receipted by its witnesses (decision
     12). Anybody may deliver a commit: it carries nothing but the owner's own public log.
   - The device may end a prepared founding sooner by a cancellation the claimer signs:
     `{"challenge":"…","exchange_id":"…","owner_aid":"<claimer>","role":"cancel_founding"}`,
     checked against the claimer's key the machine accepted at prepare. A cancelled founding is
     treated as expired. Cancel and commit exclude each other: whichever is applied first stands.
     A cancellation of an exchange already committed is refused with M; of one already expired, it
     is answered as expired.
   - Neither expiry nor cancellation frees an owner identity that anchored. Decision 7 still gives
     it up.

4. **Decision 7's "an honest machine destroys its keys" is followed as written, and this is how.**
   - The founding salt covers exactly the keys the prepared event names or commits to, at every
     generation: the classical signing keys and the post-quantum next keys. With *r* the
     exchange's derivation index (its position on the root seed's derivation path), the machine
     first derives, by ADR-061 section 1's SLIP-0010:
     - classical key *j* at `m/44'/0'/0'/r'/j'`;
     - post-quantum next key *j* at `m/44'/0'/0'/r'/(7000001+j)'`.

     Each 32-byte child seed is then replaced by HMAC-SHA-256 keyed by the salt over that child
     seed, and the key is made from the result as ADR-061 makes it from a child seed. Test vectors
     fix this. For an identity founded by an exchange, this replaces ADR-061 section 1's classical
     and post-quantum paths. Section 6's commitment `n = [classical next, post-quantum next]` is
     unchanged.
   - ADR-061 section 5 has the founding anchor "exactly `[owner seal]` (when an owner was asked
     for) followed by the messaging keyset of generation 0". For an identity founded by an
     exchange the founding carries the owner seal and no other seal (decision 6, step 2), and the
     messaging keyset is anchored by a later event of M's own log, after commit. The prepared event
     neither names nor commits to it, so decision 7 does not reach it, and it is derived as ADR-061
     has it.
   - Everything that derives M's classical and post-quantum keys derives them this way, through the
     salt kept with M's identity state: signing, rotation, owner ceremonies, restore from a backup,
     and a break-glass replacement. ADR-029's "where the identity's signing key is not the one that
     seed derives, there is no key" now reads "the one that seed derives, through the founding salt
     where the identity has one". An identity with no salt, such as a person's identity on their own
     phone, derives as before.
   - The salt is kept with the exchange. On expiry or cancellation the salt and the prepared event
     are deleted in one transaction, with the store set to overwrite deleted content (SQLite's
     `secure_delete`) and its write-ahead log checkpointed and truncated afterwards, so the store's
     own files keep no copy. Nobody holding only the root seed, or the store as it is after erasure,
     can then sign as that prepared event. Copies taken earlier by the operating system, the disk or
     whoever provides the machine are outside what erasure reaches.
   - Before it is founded a machine refuses every backup and export (a requirement on the
     implementation, not yet true of the code). On sealed hardware its store sits on the volume
     sealed to its measurement. On a computer in front of the person, the operating system's backups
     and snapshots can copy the store, so erasure there reaches only what this software controls.
   - At commit the salt is kept with M's identity state, which the machine's backup carries from
     then on, so a restore brings M's keys back.
   - The index is allocated once, from the `delegated-identity` pool of the store's relationship
     index counter, and never again. That pool starts at 3000001, apart from every other pool's
     start, in both the SQLite store and the file store, which take each pool's start from one
     definition (`PoolBase`). A file store counter written when that store started pools at 1 is
     raised to its pool's start when next used, so it never runs on in another pool's range.
     Private keys are held in memory only while they are used.

5. **The offer carries the post-quantum next-key digest** (a requirement on the implementation, not
   yet true of the code). A machine's offer carries the digest of its post-quantum next key beside
   its key and next key, and on sealed hardware the attestation's binding is extended to cover it
   with them. Today the binding is the Blake3 digest of the label `IA-BOX-OFFER-V2`, then the key,
   the next key and the backup signing key, each preceded by its length in four bytes, big-endian.
   It becomes the same with the label `IA-BOX-OFFER-V3` and the post-quantum next digest after the
   next key. For a founding by an exchange, decision 6 step 2's "the next-key digest matches" reads:
   the event's next-key digests are exactly the digest of the offered next key and then the offered
   post-quantum next digest, in that order, with a threshold of one (ADR-061 section 6). The
   implementation's test vectors fix the binding's bytes.

6. **A break-glass replacement of a root names fresh owners.** A break-glass replacement swaps an
   identity's root identifier for a new one, sealed by a rotation of the old (ADR-061 section 3).
   That section says the new root's "witnesses and its owner default to the old root's". The
   witnesses still default when none are named. Where the old root has owners, the new root names a
   fresh owner identity for each (decision 9), and each anchors the new root's inception before it
   is published. Where the old root has owners, a new root naming no owner, or any of the old
   root's, is refused, by decision 8, since the new root is a different Identity Agent. The old
   root's owner identities stay anchored to the old, retired root. The break-glass commit carries
   each fresh owner's key log, and the machine commits only when each log anchors the prepared
   inception (decision 6 step 4). The new root's keys are held by whoever asks for the replacement
   (ADR-061 section 3), not derived on the machine, so the exchange, the expiry and the salt do not
   apply. A fresh owner identity that anchored a new root which never landed is given up, as
   decision 7 says.

### What stays as it was

Every other point of decision 7, and decisions 1 to 14. This amendment ships with them and relaxes
no check.

### What existing deployments must do

Nothing more. No machine prepares a founding before this ships. The test vectors for "every point
at which a founding can be interrupted" include a founding that expired, one that was cancelled,
and a commit whose answer was lost, followed by a forged "expired".

## Amendment 2 (2026-11-30): a given-up owner identity whose machine turns out founded

**Status:** Accepted. **Amends:** decision 7. **Supersedes:** in Amendment 1 item 2, the phrase "X
owns it as decision 7 says", where the case below applies.

### What changes

Decision 7 says a given-up X "never again anchors or signs an owner request as X", and that a
machine it anchored "gains an owner that signs nothing". Amendment 1 item 2 says that if M turns out
to have been committed, "X owns it as decision 7 says".

### Decision

Where the owner's device that gave X up later completes M's founding itself, X signs owner requests
for that M alone. Completing it means all three: the machine's answer to the commit names the M the
device checked, the address proves it holds M's key (decision 5), and the device records M. X still
never anchors again, and is never used for any other Identity Agent.

### Why

A person may abandon a founding while the machine cannot be reached (decision 7). Without this, a
machine that had in fact committed is left founded with an owner nobody can ever direct.

### The limit

X cannot extend its own key log again. Nothing that keeps M usable needs it to: an owner carried
over by a rotation of M does not anchor again (decision 9), the way back from a duplicitous owner log
is a rotation of M that X requests and a fresh owner identity anchors (decision 10), and a
break-glass new root names fresh owner identities in any case (Amendment 1 item 6). What X loses is
its own future: a rotation of X, or a new anchor after a recovery of X removes one, is not made. An
owner that wants X replaced as M's owner does so by the ownership ceremony, in which a fresh owner
identity enters M's owner set and anchors that rotation.


## Amendment 5 (2026-12-05): an owner identity is made from a draw, and its bytes travel with its sealing key

An owner identity is made from 32 random bytes (the key derivation contract's purpose 8), recorded
first so no two are made from the same bytes, and is no longer allocated an index from a pool, so
"The way out"'s concern that a device which lost its store restarts the pool no longer arises. Its
founding commits to two next keys, and it is handed out only once a witness holds the founding
(ADR-031 Amendment 1). The request to prepare a founding carries the owner identity's bytes beside
each sealing key (`backup_seal_owner_bytes_b64`), signed, and a machine refuses a key sent without
its bytes, and bytes that do not go one with each key or repeat
(`contracts/founding/founding-exchange.md`). An owner identity made at an index is not read: state
from before this amendment is not supported, since no released adopter depends on it (ADR-089
Amendment 1, decisions 13 and 14).


## Amendment 6 (2026-12-07): an organisation's owners alone change its keys and its owners

An organisation's Identity Agent runs on a machine, M. The machine signs the organisation's daily
work. The organisation's owners, and they alone, change its keys and its owners. An organisation
is restored only by its owners' approval from their own devices: a machine takes no restore by
anybody's recovery words, so it never makes an owner's key (rule 9). The rules below
hold for every event this core makes and every rotation an owner's device signs. They do not bind
owners who meet the threshold and sign with their keys outside their devices: KERI accepts any
rotation they make, and only what it accepts is enforced for them (see "Limits"). What any KERI
verifier enforces is the thresholds: a rotation is signed by owners to the next threshold of the
establishment event before, and by keys to its own signing threshold. Rule 6 is a check each
owner's device makes before it signs, and rule 10 one the machine makes of itself. Each rule has
at least one test named for it (`TestRule01…` to `TestRule13…`), listed under "The tests" after the
rules.

**Read first:** ADR-061, how a key event is prepared, signed and committed, and
`identity-agent-core/contracts/owned/owned.md`, what an owner seal is. The format of an owners'
rotation, with worked examples another implementation can check itself against, is
`identity-agent-core/contracts/owned/owners-rotation.md`. Words used below:

- *the engine*: this core's KERI engine (`identity-agent-core/keriengine`), which keeps and checks
  key logs.
- *purpose 7*: the key derivation contract's purpose for an owner's key (ADR-089).
- *the claim code*: the code a machine waiting to be owned shows on its screen, or is issued when
  it is set up, which proves who set it up (ADR-034).
- *decision 1* and *decision 9*: this ADR's own decisions; *the check of the two logs* is decision 1.
- *a pair*: the digests of an owner's next classical key and next post-quantum key.
- *index* and *ondex*: where a signature's key is in the event's own keys, and where the digest
  that key opens is in the next keys of the establishment event before.

**What control means here.** Control is who can change the organisation's keys and owners, its
establishment events. Everything else the organisation signs, the machine signs alone: its
interaction events (the credentials, registries, delegation approvals and messaging keys they
anchor), its sign-ins, its messages and its address records. The grants, credentials, delegations
and backups an owner asks for go through the owner-only routes (ADR-050), which any one owner the
log names may use, and the machine signs them. Those routes bind a machine that runs this core as
built. A machine that is taken signs as the organisation without them, until the owners replace
its key (rule 10 and "Limits"), and cannot change its keys or owners.

1. **A founding lists the machine's key and the founding owner's key.** M's inception has no
   delegator and sets no configuration trait. Its signing keys are the machine's key, then the
   founding owner's key, and its signing threshold gives the machine `"1"` and the owner `"0"`. Its
   next keys are the founding owner's next pair (a classical key's digest and a post-quantum key's
   digest), with the next threshold `["1","1"]`. The machine commits to no next key of its own.
   Thresholds are written as the engine writes them: one clause is written flat.
2. **The owner's key is made on the owner's device, for the owner identity the founding names.** It
   is the key derivation contract's purpose 7 key (ADR-089), made for the owner identity that the
   founding's owner seal names, never for the identity that claimed the machine. The request to
   prepare a founding carries that key, its next pair, and that key's own signature over the claim.
   A machine refuses a prepare without them.
3. **The owner's device checks the founding before it anchors it:** the second signing key is its
   own purpose 7 key for the named owner identity; the signing threshold gives the machine `"1"`
   and the owner `"0"`; the next keys are exactly its own pair, with `["1","1"]`; no trait is set.
4. **Every later establishment event has the same shape.** Its signing keys are the machine's key
   first, when the event lists one, then one key per owner in the order of its owner seals. Its
   signing threshold gives the machine `"1"` and each owner `"0"`. An event that lists no machine
   key (a hand-over) gives the owners the signing weights: where no owner is carried, a count of T
   over their keys; where an owner is carried forward (below), `"1/T"` to each owner who takes part
   (`"1"` where T is 1) and `"0"` to each owner carried. Either way any T of the owners who take
   part meet it, however many take part (their weights may add up past 1, which keri-go and keripy
   1.3.6 accept: `handed-over-three-of-four-weights-past-one` in
   `identity-agent-core/server/owners-rotation-vectors.json`), and a hand-over in which
   fewer than T take part is not made. Its next keys are each owner's pair, in seal order, and
   nothing else. Its next
   threshold counts owners, one group per owner, so an owner that reveals both of its keys counts
   once. Where every owner must act (T = N) each owner is one plain clause, `[["1","1"], …]`,
   which keripy releases before 1.3 also read. Where fewer must act (T < N) each owner is a nested
   group weighted 1/T, `[{"1/T":["1","1"]}, …]`. Either way one clause is written flat, so a
   founding's `[["1","1"]]` is written `["1","1"]`. Either key of an owner's pair meets its group:
   the post-quantum key is a reserve its owner may reveal in place of the classical one (ADR-061
   section 6, stage one). Revealing it needs a CESR code for the key that is not assigned yet, so
   no device makes such a rotation yet (see "Limits"). Until an owner reveals a key only its
   digest is in the log, a Blake3-256 digest (ADR-061 section 1). That keeps the key safe on the
   assumption pre-rotation rests on: that nobody, with a quantum computer or without, finds a key
   from its digest. An owner's revealed key carries no signing weight while a machine key is
   listed.
5. **A ceremony's threshold T counts owners only:** 1 ≤ T ≤ N, where N is the number of owners. The
   machine is never a party to it.
6. **An owner's device signs a rotation of an organisation only when** it is an establishment event
   of the organisation that invited it, the rotation names this device's identity as an owner
   (one the log names already, or one its person agreed to be brought in as, below), every
   next digest is an owner's, no set of fewer than T owners meets the next threshold, and one owner
   revealing two keys cannot count twice. Precisely: for every set of fewer than T of the owners
   the rotation names, the next threshold, read as KERI reads it, is not met when each owner in
   the set opens both digests of its pair (places 2j and 2j+1 of the next keys for the owner at
   place j); and with every owner in, it is met. The device tries every such set, which bounds the
   owners it checks (see "Limits"). It also refuses a rotation that changes the witnesses,
   carries a field a rotation does not have, or anchors anything but the listed owners' seals in
   order; that lists an owner who is not signing with any key or pair other than the log's; that
   leaves out an owner its person did not agree to remove, or lists one they did; that brings in
   an owner its person did not agree to add, or leaves out one they did; that lists an owner it
   brings in with any key or pair other than the ones that owner's identity signed for, or with a
   key of the machine; that reveals the key of another owner the log names with any key or pair
   other than the ones that owner bound with the key it reveals, or with no statement from them;
   that commits an owner who takes part to a key the rotation lists, or to a next key the event
   before committed to, its own revealed key included; whose thresholds differ from those rule 4 gives; that commits to the machine's key; that lists a
   key, or commits to a next digest, used by any establishment event before the newest one and not
   carried by the newest (the digest of a key such an event listed counts as used; a key is compared as the key it is, so an Ed25519 key under either of its
   codes is one key, and a next digest the newest does not carry must be a Blake3-256 digest, the
   one code every commitment is made in); that names no
   owner; that lists no machine key, a hand-over, refused on every route with `code`
   `a_hand_over_is_not_signed_yet` until a handed-over organisation can rotate again (see "After a
   hand-over nothing in this core signs for the organisation", under "Limits"); or that does not
   list this device's own owner key and the pair it makes next. It signs
   at its own place only: an owner the log names opens the digest it committed to, and an owner
   brought in signs as a current key only. An owner who takes no part is protected by this rule,
   on every other owner's device, and not by KERI (see "Limits").

   **One rotation from each establishment event.** A device signs at most one rotation of an
   organisation from each establishment event of its log, whichever request asks: an invitation
   into a ceremony, a replacement, or a restore its owner approved. The establishment event is
   the newest one in the log the rotation follows, whose next threshold it meets. A rotation
   can follow it at two places, after the end of the log or straight after the event,
   superseding the interactions after it, and both open the same committed owner keys, so the
   record is kept by that event and not by the place. The device records the establishment
   event, the rotation, its place, the key generation and the key's place in the event in its
   store (`owner_rotation_signatures`, store migration 72), on disk, before the signature
   exists, and keeps the record for good. A different rotation from an establishment event it
   has signed one from is refused, at either place. The same rotation is signed again, with
   the same key at the same place, since an answer lost on the way back is asked for again.
   Every rotation a device signs from one establishment event lists the same key of its own and
   commits to the same pair next, since both follow from where the log stands, so whichever of
   them the witnesses hold, its owner can sign the next rotation from it. The record binds the
   device of an owner brought in the same way, from the first rotation it signs, whether or not
   that ceremony is finished.

   **An unfinished rotation can be abandoned.** The organisation's machine may never add its own
   signature to a rotation an owner's device signed, and the log then stays at that
   establishment event. So the device signs a different rotation from the same establishment
   event when all three hold: every rotation it signed from it was signed more than 24 hours
   before (the time a restore by approval and a replacement wait for their signatures);
   the witnesses the log names, read by the device and never taken on the machine's word, hold
   no establishment event after it, by one rule on every route: of n witnesses with a threshold
   of t, n-t+1 answer with a copy that reaches that event and lists no establishment event after
   it (interactions after it do not count against it), each confirming over a fresh nonce that
   its newest event is one that copy holds, that event or a later one; and the person confirms on the device that
   the earlier rotation is abandoned (`abandon_earlier` in `POST /api/redeemed-invites/ceremony-signature` and in
   `POST /api/restore/device/outcome`). A refusal the person may answer this way carries
   `Refusal-Code: another_rotation_signed_from_this_event` (in the outcome's answer,
   `refusal_code`). The earlier rotation is then recorded as abandoned (`abandoned_at`), in the same
   transaction as the new one, and is never signed again. Why n-t+1: a rotation the witnesses
   hold, receipted to their threshold, is held by at least t of the n, and any n-t+1 of them
   include one of those t, which then answers holding it. That assumes a witness answers with what
   it holds, or not at all (it fails by stopping). A witness that answers with a copy leaving out
   a rotation it receipted is duplicitous in KERI's sense, and a watcher that sees both copies
   shows it (see "Limits"). Abandoning frees this device only: it
   does not withdraw the signature already given, and a machine that held the earlier rotation
   back can still publish it (see "Limits"). Both commit to the same next keys of this owner, so
   the owners rotate again from whichever the witnesses hold, where the owners that rotation names
   meet its next threshold (see "Limits"). An ordinary ceremony has no time bound of its own (a
   replacement ends a day after it began), so its signatures can still be gathering past the 24
   hours. Abandoning needs the person's confirmation as well, and a rotation still being gathered
   is one its person has no reason to abandon. Where one is abandoned all the same, and is then
   finished and published, the damage is held to which of the two stands: every rotation this
   device signed from that event commits its owner to the same next keys, so the owners rotate
   again from either. A log that names no witnesses has
   nobody but its machine to say no later rotation is in force, so nothing from it is abandoned
   (see "Limits").

   **Owners brought in sign first.** An owner's device whose owner is named now signs a rotation
   that brings owners in only once each owner brought in has signed that exact rotation: their
   signature is served with the terms (`rotation_signature`), and the device checks that it sits
   at the place the rotation lists the key their binding statement names and verifies over the
   rotation's bytes. So nobody is named an owner by a change they have not signed with their own
   key. Owners brought in sign in any order among themselves. A hand-over is held to the same.

   **What an owner brought in signed for.** When a person brought in accepts, their device signs
   a binding statement with the key their owner identity's log puts in force, apart from the
   redeem text (ADR-030 Amendment 2), which names the invitation. The statement is one JSON
   object in the one form every signed text takes (string values, keys sorted, no whitespace),
   with these fields: `role` (`an_owner_taking_part_binds_their_keys`), `organisation` (the
   organisation's identifier), `prior_said` and `prior_sn` (the organisation's newest
   establishment event when the person accepted, the one the ceremony starts from, its sequence
   number in lowercase hex), `owner_aid`, `owner_key` (the owner key it takes part with),
   `owner_next_digest` and `owner_next_post_quantum_digest` (the pair beside it), `name` (the
   name the person shows, or empty), and `ceremony` (the ceremony the invitation names: the
   organisation signs its id into the invitation's Ask as `ceremony_id`). The organisation's
   Identity Agent refuses an acceptance whose statement does not bind the keys given to this
   organisation at that event in this ceremony. Each owner's device takes a statement only where
   its `ceremony` is the one the device's own invitation named. The organisation chooses that
   id, so it keeps an honest organisation's ceremonies apart, and on its own does not stop a
   statement from an abandoned ceremony being served again in the next; what stops that is the
   signature of each owner brought in on the exact rotation, which an owner named now checks
   before it signs ("Owners brought in sign first", above). The
   ceremony's terms serve the statement beside that owner as `binding`: the statement as signed
   (`statement`), the signature (`signature`) and the identity's key log (`kel`). They serve the
   event the ceremony starts from as `from`, and name no invitation code. The device is told the
   owners its person agreed to add, each with that proof and the comparison code its person
   confirmed (`added`, each with `compared_code`, in
   `POST /api/redeemed-invites/ceremony-signature`). It checks each log, then the signature by the
   key the log puts in force, then that the statement names this organisation and the newest
   establishment event of its log as the device verified it, and only then takes the key and pair
   the statement names as that owner's. A statement made for another organisation, or for a
   change from another event of this one, is refused.

   **What an owner named now who takes part signed for.** Such an owner reveals the key the log
   committed to for them, and the rotation lists a new pair at their place. Knowing the key is
   not taking part: once one rotation that reveals it exists, whoever holds that rotation knows
   the key, and could list it beside a pair of their own. So when an owner named now accepts,
   their device signs the same binding statement, in the same form with the same `role`, with the
   key it reveals instead of with its identity's key: `owner_key` is that key, and
   `owner_next_digest` and `owner_next_post_quantum_digest` its new pair. The organisation's
   Identity Agent refuses an acceptance whose statement is not signed by the key given, or does
   not bind the keys given to this organisation at that event in this ceremony. The terms serve it
   beside that owner as `binding`, with no key log (`kel` is null): the key is the one the
   organisation's log committed to, which every device has already checked. Every owner's device,
   an incoming owner's included, is told the statement of each other owner named now who takes
   part (`revealed`, each with `aid`, `statement` and `signature`, in
   `POST /api/redeemed-invites/ceremony-signature`). It checks the signature by the key the
   statement names, and that the statement names this organisation, the newest establishment event
   of its log as the device verified it, and the ceremony its own invitation named. It refuses a
   rotation that reveals another owner's key with a key or pair other than the ones their
   statement names, or with no statement, with `Refusal-Code:
   an_owner_who_reveals_a_key_did_not_bind_their_pair`. Its own place it checks against the keys
   it makes. In a restore by approval, the restoring owner's key and pair are named in the
   approval their identity signs, and no other owner binds anything, so an owner's device refuses
   a recovery rotation that reveals any other owner's key (`refusal_code`
   `an_owner_who_reveals_a_key_did_not_bind_their_pair`). A carried owner reveals nothing and
   binds nothing. So each relationship a rotation states, this key and pair are that owner's, is
   proved by that owner.

   **The comparison code.** A statement proves only that an identity signed it, and an
   organisation's Identity Agent could make an identity of its own and accept an invitation as
   it. So each statement gives a comparison code: the SHA-256 digest of the statement as signed,
   whose first 20 bytes are read as five unsigned big-endian 32-bit numbers, each taken modulo
   10000 and written as four decimal digits, with leading zeros, the five groups separated by spaces
   (`6926 7008 8939 6338 7290` for the text `{"role":"x"}`). The phone of the person brought in
   shows it when they accept. Before its person agrees, an existing owner's device asks the
   Identity Agent on the device itself, never the organisation's, what it makes of each owner
   brought in (`POST /api/redeemed-invites/ceremony-incoming-owners`). That Identity Agent checks
   the statement the terms serve and works the code out from it, reading no code from what the
   organisation serves. It answers with the code and the name the statement carries once its
   signature holds, and why where it does not. The two people compare every group of the codes
   over a channel the organisation does not carry, a call or in person, and the person confirms
   each that matches. The device signs a rotation that brings in an owner only where the code its
   person confirmed is the one it works out again from the statement it checked, and records the
   codes confirmed with what was agreed. The name shown for an owner brought in is the one their
   checked statement carries,
   never the label typed when the ceremony started, which the terms serve apart as `label`. The
   code is about 66 bits: for another identity's statement to give the same code, somebody must
   try about 2^66 statements, which no machine does in the minutes a ceremony is open.

   **Who hands in a signature.** Each owner's device hands in its own signature through its own
   invitation. The organisation's Identity Agent refuses a signature handed in through an
   invitation at any place but that of the key the invitation was accepted with, so an owner is
   never shown as having signed with another owner's signature.

   **How the device of an owner brought in checks the same rotation.** The log does not name
   that owner yet, so their device does not check the rotation as an owner already named: it
   opens no digest the event before committed to. It checks it under its own agreement. Its
   person accepted the invitation as the owner identity the device holds for this organisation,
   and that identity is one of the owners `added` names, with its own proof, like any other
   owner brought in. Every other check above holds for it unchanged, its own owner key and next
   pair included. Its signature is a current key only (`current_only`), so it never counts
   toward the next threshold of the event before. Where the rotation lists a machine key it
   carries weight `"0"`. In a hand-over it counts toward that event's own signing threshold, as
   the signature of any owner who takes part does; in neither does it count toward the next
   threshold of the event before, which only the owners the log names can meet.
7. **The owners are read one way.** They are the identities the newest establishment event names by
   owner seals. Seal j goes with the j-th of the last N signing keys and the j-th next pair. An
   establishment event that names none has no owners. The machine obeys those owners, any one of
   them, and no other, and the check of the two logs (decision 1) reads the same set.
8. **Who alone can do what.** The machine alone makes interaction events only. A rotation needs the
   owners to the prior next threshold and the signature of every machine key it lists. The owners
   alone can rotate to an event that lists no machine key (a hand-over), and can name a new machine
   key only with that key's own signature. Nobody else can change anything. After a hand-over no
   machine key is listed, and the machine holds no key of the organisation and signs nothing for
   it. KERI takes an event the owners sign with their own keys to the signing threshold the
   hand-over set, but no owner's device makes or signs one yet, and no ceremony, replacement or
   recovery rotation is made from a log that lists no machine key (see "Limits").
9. **The machine never rotates alone and never commits to its own next key.** A routine change of
   the machine's key, a recovery rotation and the replacement of a machine each list a new machine
   key that the owners name and that key signs. An owner's device signs a rotation that lists a
   machine key other than the one in force only with the machine's attestation of that key (see
   "Every new machine key comes with its attestation"), and only where the ceremony's terms show
   that somebody with standing proposed that key: the machine key in force signed the proposal for
   this ceremony, the approving owner's opening of a restore names it, or an owner the log names
   signed the request for a replacement naming it. Otherwise it refuses with
   `machine_key_not_proposed` (ADR-029 Amendment 12 decision 11). A recovery rotation is made only by a
   restore the owners approve from their own devices, whose devices sign it: the approving owner's
   alone where that owner meets the owners' threshold alone, and otherwise the owners' ceremony the
   approving owner opens, in which every owner's device checks the new machine key against that
   owner's signed opening (ADR-029 Amendment 12 decision 2). A machine refuses a
   restore by recovery words before it opens anything: `POST /api/recovery/verify`, `start` and
   `sessions/{id}/activate` answer 409 with `code` `the_owners_approve_this_restore`, so no owner's
   words, and no key they make, ever reach a machine. A person's device, which is restored by its
   person's words, refuses the same way an archive that carries a machine's own root seed or whose
   key log names owners in any establishment event.
10. **A machine stops signing as the organisation** when the witnessed log's newest establishment
    event does not list a key it makes as the identity's signing key (the one key whose signature
    alone meets the signing threshold, see "What a reader of an organisation's log sees"), and
    signs again once such an event does. A key it makes listed at weight `"0"` signs nothing
    alone, so it does not count. A machine restored from an archive makes its new key through a
    salt of its own that the archive does not carry, so the machine it replaces, holding the same
    archive's seed, makes no key the recovery rotation lists and stops once its witnesses hold
    that rotation (ADR-029 Amendment 12 decision 10). The machine reads that key as every place reads the key an
    identity is recorded under (`drivers.SigningKeyOfRaw`), which for a log that names owners is
    always the identity's signing key: the stage-two reading below is never taken of one. A rotation at the place after the newest establishment event,
    which supersedes the interactions after it, is KERI's recovery rotation and part of the
    witnessed log, not a contradiction of it: keri-go and keripy 1.3.6 both take it in place of
    those interactions (`organisation/replacement-supersedes-an-interaction`, judged by keripy in
    `TestAMachineIsReplacedThroughARealWitnessAndTheOwnersPhone`). An owner's device signs a
    rotation at that place only for a replacement or a restore, whose machine key in force is gone
    or not trusted: where it names a new machine key that an owner's request for a replacement or
    an approving owner's opening of a restore proposes. A rotation that keeps the machine key in
    force, or names a new one the machine in force proposes (a routine change of its key), is
    signed only after the end of the witnessed log, so the machine cannot set aside, through an
    ordinary ceremony its person agreed to for another reason, an interaction it anchored, a
    revocation say. Otherwise the device answers 409 with `Refusal-Code`
    `interactions_set_aside_by_the_same_machine`.
11. **An organisation is founded only by the exchange.** The core's own inception route is refused on
    a machine that waits to be owned, and no owner is sealed onto an identity whose founding does
    not list that owner's key.
12. **A machine that has no backup is replaced through the owners.** A machine that waits to be owned
    records an existing organisation only when its own seed makes the machine key that the newest
    establishment event lists, and the owners signed that event to their threshold.
13. **What a key log shows holds as keripy 1.3.6 judges it,** as well as the core's engine and the
    witness service (ADR-070): whether each event is valid, whether its signatures meet its
    thresholds, and at which index and ondex each one counts. What a log does not show (a device's
    record of what it signed, the binding statements and comparison codes, a machine's attestation,
    and the routes) keripy does not judge; each is held by this core's own tests, named under its
    rule below. `identity-agent-core/interop/verify_keripy.py` is the judge; `go test` runs it
    where the interpreter `KERIPY_PYTHON` names (else `python3`) has keri 1.3.6, skips it where none
    has, and fails instead of skipping under `IA_REQUIRE_INDEPENDENT_CHECK=1`. Whoever runs the
    checks sets that; nothing in this repository does, so a run without keripy skips the judge (see
    "Limits").

### The tests

All in `identity-agent-core/server/`.

| Rule | Tests | File |
|---|---|---|
| 1, 2, 3 | `TestRule01AFoundingListsTheMachinesKeyAndTheFoundingOwnersKey`, `TestRule02TheOwnersKeyIsMadeForTheOwnerIdentityTheFoundingNames`, `TestRule03TheOwnersDeviceChecksTheFoundingBeforeItAnchorsIt` | `the_rules_an_organisations_keys_obey_test.go` |
| 4, 5 | `TestRule04EveryLaterEstablishmentEventHasTheSameShape`, `TestRule05ACeremonysThresholdCountsOwnersOnly` | `an_organisations_owners_change_its_owners_test.go` |
| 4 | `TestACarriedOwnersKeyNeverCounts` | `the_key_state_a_ceremony_makes_test.go` |
| 6 | `TestRule06AnOwnersDeviceSignsOnlyARotationThatKeepsTheRules`, `TestRule06NobodyButAnOwnerChangesTheirPlace` | `an_owners_device_signs_only_a_rotation_that_keeps_the_rules_test.go` |
| 6 | `TestAnOwnerBroughtInIsListedOnlyWithTheKeysTheirIdentitySignedFor`, `TestAnOwnersDeviceBringsInOnlyTheOwnersItsPersonAgreedTo`, `TestAnOwnerNamedNowSignsOnlyAfterEachOwnerBroughtInHasSigned`, `TestAStatementFromAnAbandonedCeremonyIsRefused`, `TestTheComparisonCodeIsTheDevicesOwnNeverTheOrganisations`, `TestAStatementSignedForOneIdentityIsNoProofForAnother`, `TestEveryGroupOfTheComparisonCodeIsFourDigits`, `TestTheComparisonCodesWorkedExampleIsTheCodeWorkedOut` | `an_incoming_owners_keys_are_its_own_test.go` |
| 6 | `TestAnOwnersDeviceSignsOneRotationAcrossInvitations`, `TestAnOwnersDeviceSignsOneRotationFromEachEstablishmentEvent`, `TestARestoresRotationIsNotSignedWhereTheDeviceSignedAnotherFromTheSameEvent`, `TestARestoresRotationIsRecordedAsTheOneSignedFromItsEstablishmentEvent` | `an_owners_device_signs_one_rotation_from_each_establishment_event_test.go` |
| 6 | `TestAnIncomingOwnersDeviceSignsOneRotationFromEachEstablishmentEvent` | `an_incoming_owners_device_signs_one_rotation_from_each_event_test.go` |
| 6 | `TestAnOwnerWhoRevealsAKeyIsListedOnlyWithThePairTheyBound`, `TestARestoreRevealsNoOwnerButTheOneRestoring`, `TestTheOrganisationChecksAndServesTheStatementOfAnOwnerWhoReveals` | `an_owner_who_reveals_a_key_binds_the_pair_listed_for_them_test.go` |
| 6 | `TestAnOwnersDeviceSignsNoRotationThatUsesAKeyOrDigestAgain`, `TestANextKeyIsCommittedToInOneDigestCode`, `TestNoOwnerCommitsToAKeyTheRotationListsOrOneCommittedBefore` | `an_owners_device_signs_no_key_used_before_test.go` |
| 6 | `TestAnOwnersDeviceAbandonsARotationItsMachineNeverFinished`, `TestAnOwnersDeviceDoesNotAbandonARotationAWitnessHoldsALaterOneTo`, `TestARestoresRotationIsSignedOnceTheEarlierOneIsAbandoned`, `TestAnEarlierRotationIsAbandonedOnlyWhereEnoughOfSeveralWitnessesHoldTheLog`, `TestTheOwnersRotateAgainFromTheAbandonedRotationWhereTheMachinePublishesIt`, `TestNothingIsAbandonedFromALogThatNamesNoWitnesses` | `an_owners_device_abandons_an_unfinished_rotation_test.go` |
| 7, 8, 9 | `TestRule07TheOwnersAreReadOneWay`, `TestRule08WhoAloneCanDoWhat`, `TestRule08TheMachineSignsDailyWorkThroughItsOwnRoute`, `TestRule09TheMachineNeverRotatesAlone` | `the_rules_an_organisations_keys_obey_test.go` |
| 9 | `TestAnOwnersDeviceSignsANewMachineKeyOnlyWithItsAttestation` | `an_owners_device_signs_only_a_rotation_that_keeps_the_rules_test.go` |
| 9 | `TestAnOwnersDeviceSignsARestoresNewMachineKeyOnlyWithItsAttestation` | `an_owner_signs_the_recovery_rotation_of_a_restore_test.go` |
| 9 | `TestATwoOfThreeOrganisationIsRestoredByTwoOwnersApprovals`, `TestARestoresCeremonyIsOpenedOnlyByTheApprovingOwner`, `TestEveryOwnersDeviceChecksTheNewMachineKeyAgainstTheOpening` | `a_restore_by_several_owners_approvals_test.go` |
| 9 | `TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake`, `TestARestoreIsRefusedOnAKindOfDeviceThatDoesNotTakeItsSeed` | `a_restore_by_one_owner_of_several_test.go`, `the_kind_of_device_is_declared_before_start_test.go` |
| 6, 10 | `TestRule06AnOwnersDeviceSignsNoHandOver`, `TestRule10OnlyANewMachineKeySetsInteractionsAside`, `TestRule10TheMachinesOwnNewKeySetsNothingAside`, `TestRule10AReplacementStillSetsInteractionsAside` | `an_owners_device_signs_no_hand_over_and_sets_nothing_aside_unasked_test.go` |
| 8 | `TestAHandOverIsRefusedWhenAskedToStart` | `a_hand_over_waits_until_a_handed_over_organisation_can_rotate_test.go` |
| 8 | `TestAfterAHandOverTheIntroductionNamesNoOwnersKeyAsTheIdentitys` | `after_a_hand_over_no_owner_key_is_the_identitys_test.go` |
| 10 | `TestRule10AMachineStopsSigningWhenTheLogDoesNotListItsKey`, `TestRule10AMachineReadsTheRotationThatSupersedesItsInteractions`, `TestRule10AHandOverIsNotClearedByTheWitnessedLog` | `the_rules_an_organisations_keys_obey_test.go` |
| 11, 12, 13 | `TestRule11AnOrganisationIsFoundedOnlyByTheExchange`, `TestRule12AMachineWithNoBackupIsReplacedThroughTheOwners`, `TestRule13WhatAKeyLogShowsHoldsAsKeripyJudgesIt` | `the_rules_an_organisations_keys_obey_test.go` |
| 12 | `TestAReplacementIsAskedOnlyByAnOwnerWithTheOrganisationsLog`, `TestAnOwnersDeviceSignsAReplacementOnlyForTheAttestedKey`, `TestARotationSupersedesOnlyTheInteractionsAfterTheNewestEstablishmentEvent` | `a_machine_with_no_backup_is_replaced_through_its_owners_test.go` |
| 12 | `TestAMachineIsReplacedThroughARealWitnessAndTheOwnersPhone`, `TestAnOwnersDeviceAsksToReplaceOnlyAnAttestedMachineForItsOwnOrganisation` | `a_machine_is_replaced_through_real_witnesses_and_phones_test.go` |
| 4, 13 | `TestTheOwnersRotationVectorsHold`, `TestAnIndependentImplementationAgreesWithTheOwnersRotationVectors`, `TestAKeyListedTwiceIsRefusedByKeriGoAndAcceptedByKeripy` | `the_owners_rotation_vectors_test.go` |

Rule 13's cases are logs made through the real routes, each given to this core's witness service
and to keripy 1.3.6, which agree on all of them. Accepted: a founding; a routine change of the
machine's key; two of two owners; one of two with the other carried forward; that carried owner
rotating later; two of three; a replacement at two of three with an owner carried; removing an
owner; removing an earlier owner through the remaining owner's own phone, whose signature names
index 1 (its new place) and ondex 2 (its place before); a hand-over; a restore by the founding
owner's approval at one of two. Refused: the machine rotating alone; a
routine change signed by the machine alone, or by the owner alone; two of two with one owner's
signature; a replacement below the threshold; the machine's key signing an interaction after a
hand-over; and a carried owner's own rotation after the other owners listed another pair in its
place (see "Limits").

### Decision 3, step 2, is amended

Decision 3, step 2, says: *"a rotation that carries none leaves the set as it was."* That is
replaced by rule 7: **an establishment event that names no owner leaves the identity with none.**
An interaction event names nobody and changes nothing. So every establishment event of an
owned identity names its owners again, in the same order, whichever route makes it, and the owned contract
(`identity-agent-core/contracts/owned/owned.md`, "the owner set in force"), its vectors and its
checker read the set the same way. An owner that is named again is still the same owner, and its
anchor of the event where it entered stands (decision 9).

### A ceremony is one rotation, and an owner who takes no part is carried

The owners change the organisation's keys and owners in one rotation, through the ceremony of
ADR-061 Amendment 6 and ADR-030 Amendment 5. Every owner who takes part holds an invite, the
owners named now included. The rotation is made once every person brought in has accepted and
the owners named now who accepted meet the next threshold of the event before. Every owner who
accepted signs it, the people brought in before the owners named now (rule 6), and the machine
signs last, with the key the rotation lists for it. Until
then the machine's key, which alone carries signing weight, has not signed, so nothing is in the
log. A hand-over lists no machine key, so it is made by the owners' signatures alone as soon as
T of them and the prior next threshold are met. A person it brings in signs before the owners
named now (rule 6), so nobody is named by a hand-over they did not sign. No owner's device signs
a hand-over yet (rule 6), and a ceremony is not started for one (see "After a hand-over nothing in this core signs for the
organisation", under "Limits").

**"The machine signs last" is an order, not the protection.** What stops a change the owners
did not make is two checks. The first is the thresholds the engine, the witness service and
keripy 1.3.6 apply to the event: the owners' signatures must open the next keys of the event
before to its next threshold, and the machine key the event lists must sign it, since it alone
carries signing weight. The second is rule 6 on each owner's device, before that device signs.
A machine that signed first, or signed a rotation of its own, would still lack the owners'
signatures the first check asks for, and could get them only past the second. The order serves the owners only: their devices see the rotation before
it can be in the log. A restore by an owner's approval runs the other way round. The machine
being restored names its new key and the owner's part, signs, and holds the rotation; the
owner's device reads it, checks it against the witnessed log and against the keys only it
makes, and signs it (ADR-029 Amendment 12). The same two checks decide it. Where the owners must
act together, the restore's rotation is made by the owners' ceremony, in the order above, once the
approving owner has opened it.

**Two rotations made for the same place.** An organisation's Identity Agent runs one ceremony at
a time (`POST /api/owners/ceremony` answers 409 while one is collecting or signing), but a
replacement runs on another machine and could be under way at the same time. Whichever
rotation the engine, or a witness, receives first at a place stands. The other is refused there
(keri-go's `SignedKELResult.Admit`, `FaultPlaceTaken`; keripy 1.3.6 keeps the first
establishment event it saw at a place too; both refuse `a-second-rotation-at-a-taken-place` in
the owners' rotation vectors), with one exception: a rotation at the place after
the newest establishment event supersedes the interactions after it, and never an
establishment event. Each owner's device reads the witnessed log before it signs, so once one
rotation is witnessed it refuses the other, which no longer follows the end of the log. Before
then, each device signs only the first of the two it is asked for (rule 6, one rotation from
each establishment event).

**An owner named now who does not take part is carried forward.** Their key in force is listed
again at weight `"0"`, and their pair, unrevealed, is committed again unchanged. They keep
their own key and pair, and rotate with that pair later. Three answers about this:

- **A carried key never counts toward any threshold.** It is at `"0"` in every shape, the
  hand-over included. It cannot meet the next rotation's next threshold either: that needs a
  key whose digest the event before committed to, and the carried key is the one in force, not
  the one its owner committed to next. Only the carried pair, which its owner alone holds, can.
  This rests on no key being used twice: a carried key's digest is none of the next keys the
  event before committed to, and no key or digest stands at two places of one list. keri-go refuses a key or a next digest
  listed twice in one event, both when it builds one and when it verifies one
  (`noRepeatedKeysOrDigests`); keripy 1.3.6 does not
  (`TestAKeyListedTwiceIsRefusedByKeriGoAndAcceptedByKeripy`). An owner's device refuses a
  rotation that reveals an owner's key and commits to it again, or that lists a key or next
  digest an earlier establishment event used (rule 6), and makes each owner key afresh, one
  generation after another. Neither keri-go nor keripy refuses a key used again across events,
  so for somebody signing outside these devices nothing does (see "Limits").
- **The threshold in force governs every change, as KERI's next threshold does.** Owners who meet
  it can change the threshold and the owner set without a carried owner's signature. Requiring
  it would make a lost owner impossible to remove. They cannot change the carried owner's key or
  pair without every owner's device refusing (rule 6). So a carried owner's own pair is kept,
  and what that pair is worth is not: owners who meet the threshold can raise it so the carried
  owner counts for less, remove them, or hand the organisation over, and each of these changes
  what the carried owner can do without their signature. An owner is removed by a rotation the
  owners who stay sign to the threshold in force; where they cannot meet it (two of two removing
  one), they first lower the threshold together, then remove.
- **This is KERI's partial rotation.** keripy 1.3.6 checks the prior next threshold over only the
  digests a signature reveals (`Kever.valSigsWigsDel` satisfies it with
  `ntholder.satisfy(indices=self.exposeds(sigers))`, and `Kever.exposeds` counts a prior next
  digest only where the key a signature names matches the digest at that signature's prior
  index, its ondex, wherever the key stands in the event's own keys; `an-owner-carried-forward`
  and `an-earlier-owner-removed` in the owners' rotation vectors, judged by keripy in
  `TestTheOwnersRotationVectorsHold`). Digests nobody reveals are
  never
  required, so they may be committed again. Listing the carried owner's key in force again at
  `"0"` is this design's layout, one key per owner seal (rule 7), not something KERI requires.

### Every new machine key comes with its attestation

A rotation lists a new machine key in three cases: a routine change of the machine's key, a
replacement of a lost machine, and a restore. **An owner's device signs such a rotation only with
the machine's attestation of that key**, and refuses without one, with one of another key, or
with one the device cannot check (503 while it cannot yet). The attestation proves that the key
is held in sealed hardware running code the owner's device accepts. It does not say which
machine. That rests on the claim code, which only whoever set the machine up holds, on the
owners agreeing to the offer, and on the new key signing the rotation at its own place.

- **A routine change** is a ceremony started with `new_machine_key` (`POST /api/owners/ceremony
  {"new_machine_key": true}`). The machine lists the key it makes at its next generation, and the
  ceremony's terms carry `machine_offer`: the machine's attestation over that key and its backup
  signing key, made as its offer to be founded is. Asked alone, the threshold stays the one in
  force. The machine's own rotation routes (`POST /api/rotation`, and the rotation of a recovery
  session) answer 409 `owners_name_the_machines_key` for such an organisation and name that
  ceremony.
- **A replacement**'s terms carry the waiting machine's offer as `machine_offer`, and
  `replacement`, the organisation it replaces.
- **A restore by an owner's approval**: the machine's signed answer to
  `GET /api/restore/exchanges/{id}/rotation` carries `machine_offer`, an attestation of the new
  key beside the key the restore's offer was attested with. So the hardware the owner approved is
  the hardware that vouches for the new key (ADR-029 Amendment 12).
- **A restore made by the owners' ceremony**: the approving owner's device checks the same
  attestation and signs an opening naming the key and the attestation. The ceremony's terms carry
  that attestation as `machine_offer` and the opening as `restore_opening`, and each owner's device
  signs only where the two match and the opening is signed by an owner the log names
  (`TestEveryOwnersDeviceChecksTheNewMachineKeyAgainstTheOpening`).

A rotation that keeps the machine key in force, and a hand-over, which lists none, need no
attestation.

### A machine with no backup is replaced through its owners

A machine lost or taken, with no backup, is replaced by a new machine that waits to be owned
(rule 12). The identity, its owners and everything that names it are kept. What the old
machine's seed made is not: its contacts, its assets' keys, its data.

1. **The owner's device asks.** `POST /api/organisations/{aid}/replace-machine`
   `{box_url, adoption_code, accepted_measurements?}` is owner-only (ADR-050 Amendment 4). The
   device reads its own kept copy of the organisation's log (the inception it checked at founding,
   or a verified contact log) and what the witnesses hold beyond it. It answers as the owner
   identity that log names. It checks the waiting machine's offer and attestation before telling
   the machine anything (409 `attestation_refused`; 503 while the attestation cannot yet be
   checked), then sends the signed request. A device that keeps no copy of the log, or holds no
   owner identity the log names, is refused with `not_an_owner` (409 and 403).
2. **The waiting machine checks and starts the owners' ceremony.** `POST /api/pairing/replace` is
   gated as a founding's prepare is: a machine that waits to be owned, not paired, with the claim
   code, told whom to expect, and with the exchange it offered. The owner identity signs
   `identity-agent/replace-a-machine/v2`, then the exchange identifier, the challenge, the
   organisation, the offered key, the ceremony the request starts, the newest establishment event
   it follows and when it expires, one to a line (ADR-038), so a signature asks nothing of another
   machine and starts no ceremony but the one it names. It must be an owner the organisation's log
   names (403 `not_an_owner`). The machine verifies the log it is given and reads what the
   organisation's witnesses hold beyond it (409 `not_the_whole_log` where they contradict it; 503
   while too few answer). It refuses a request that follows another establishment event, has
   expired, or names a ceremony it already holds (409 `not_this_replacement`). It then holds one
   ceremony invite per owner, at the threshold in force, and answers with them. Each owner's device
   is shown, and its agreement records, the owner who asked.
3. **The owners sign.** The rotation lists the offered key first. It goes at the place after the
   newest establishment event, as KERI's recovery rotation does, so interactions the old machine
   signed after that event are superseded and the witnesses keep them only as superseded. Each
   owner's device signs only a rotation after the log's tip, or a rotation at the place after the
   newest establishment event when interactions follow it, and never below an establishment
   event. It signs one at the place after the newest establishment event only because it names a
   new machine key that the owner's request proposes (rule 10).
4. **The machine signs last and records the identity** through the founding check of ADR-029
   Amendment 10, decision 3: its seed makes the key the event lists first (ADR-029 Amendment 12).
   It records the owner who asked as the owner its sealed storage and backups open for, records
   the backup seal keys that owner sent, and sends its log to the witnesses. That is not the
   rotation's owner seals, which name every owner (rule 7): the machine obeys every owner the log
   names, and only its backups and its storage's owner recovery open for the owner who asked
   alone, as an organisation's open for its founding owner alone after a founding (see
   "Limits").

While a replacement is under way the waiting machine serves the organisation's log as it stands
at `GET /public/oobi/{aid}`, with `type` `being_replaced`, so each owner's device reads and
corroborates it there, and a founding is refused. A replacement ends a day after it began.

### A machine the log no longer lists

Each witnessing pass, at most every ten minutes, the machine reads what the organisation's
witnesses hold beyond its newest establishment event, verified and combined to their threshold
as a restore reads it. Where the newest establishment event there lists no key the machine's
seed makes as the identity's signing key, the machine records that event's digest as `identity.no_longer_listed` (store
migration 71), signs nothing as the organisation (an interaction answers 409), and
`GET /api/identity` says `no_longer_listed`. A witnessed copy that does not verify, or that
contradicts the log kept here, never stops a machine. Once an establishment event the witnesses
hold lists a key the seed makes as the identity's signing key (rule 10), the machine takes the
witnessed events into its log, sets aside (never deletes) any interaction of its own they
supersede, moves to that key, clears the mark, and signs again. A key the seed makes listed at
weight `"0"` signs nothing alone, so it does not count. A hand-over is a different state, which this check never clears.

### What a reader of an organisation's log sees

- **Every signature of an event travels with it.** A record's `cesr_signatures` lists them all.
  Beside a log served at `/public/oobi/{aid}`, the list of signature entries keeps one entry per
  event: an event one key signed is its signature, as before, and an event several keys signed is
  one counted group of controller indexed signatures (KERI's `-A##` attachment). A reader takes
  whichever of a record's list and its entry holds more signatures, and the log verifier judges
  every one of them against the thresholds.
- **"The identity's signing key"** is the one key whose signature alone meets the signing
  threshold, and without which the other keys do not, both asked of keri-go's own threshold check
  (`signingkey.TheSigningKey` in `identity-agent-core/relayproto/signingkey`, which reaches no
  network or store; `TestTheSigningKeyIsTheOneKeyTheThresholdNeedsAndTakes` in
  `identity-agent-core/drivers`). For an organisation it is the machine's key. Every place this
  core stores or serves an identity's key (the identity's record, its introduction's
  `public_key`, a restore's and a recovery's) names that key (or, at stage two, the key it is recorded under, below), and none where
  there is none, as after a hand-over (`TestAfterAHandOverTheIntroductionNamesNoOwnersKeyAsTheIdentitys`). An
  identity at stage two, whose classical and post-quantum keys sign together (ADR-061 section 6),
  is recorded under its classical key (`drivers.TheRecordedKey`). That reading is never taken of
  an establishment event that names owners: its keys are several owners' keys, and an owner at
  stage two listing a post-quantum key in their place makes the same layout, so where no one key
  signs for it, its record names none
  (`TestAKeyStateThatNamesOwnersIsNeverReadAsStageTwo`). Only
  where the machine reads its own key does it read place 0, where rule 4 puts it. A reader that checks
  what an identity signs against one key (a sign-in, a received message, an address record)
  takes that key, and refuses an identity with none, saying why. A log of several keys is
  verified by its thresholds, and an unindexed signature on an event of several keys is refused.
  A log given in parsed form, with no bytes to verify, names its key the same way, and is never
  taken as verified.
- **A sign-in carries every signature of an event too.** The key log a sign-in carries
  (ADR-021) keeps one entry per event in the same form as the list beside a served log: the
  signature where one key signed, one counted group where several did. An entry of one signature
  reads as before. So an organisation whose owners have changed its keys signs in with its
  machine's key, and a log whose owners' rotation lacks the owners' signatures establishes no
  key and is refused, by the sign-in check and by `POST /public/login/key` alike.

### Limits

Each says which kind it is: accepted by design; not built yet, where the way to close it is known
and said; or no way known.

- **An organisation with one owner depends on that owner's words.** Lost, nothing can be rotated
  again; known to somebody else, they can change the organisation's keys without its machine. A
  second owner at one of two answers loss and not theft: either owner's words then act alone. Two
  of three answers both. *Not built yet:* the ceremony that brings owners in is built; nothing yet
  asks for a second owner before anybody relies on the organisation.
- **Owners who meet the threshold can replace the machine without it.** Whoever holds that many
  owners' words can. *Accepted by design:* the threshold of owners is the protection, and
  requiring the machine would end the identity whenever a machine is lost with no backup.
- **Every change of an organisation's keys needs its owners' devices,** so a machine cannot
  change its own key on a schedule. *Accepted by design:* that is the rule.
- **A routine change of the machine's key comes from the same seed.** Whoever holds the machine's
  seed can make that key too. *Not built yet:* the machine draws a new seed of its own and
  the owners' rotation names a key from it. Until then, replace the machine.
- **The machine's proposal of its own next key proves only that the signer holds the key in
  force.** Each owner's device takes a proposal signed with the key the newest establishment event
  lists for the machine as the machine's own. Any owner who can open the machine's backup holds
  the seed that makes that key, and so can sign such a proposal for an attested key on hardware of
  their choosing, as can a restored machine before its recovery rotation. What still protects:
  owners who meet the threshold must sign, the new key must be attested as held in sealed hardware
  running software they accept, and each person compares the change before signing. *Not built
  yet:* the proposal carries the attestation of the machine in force, made over the proposal, so
  only sealed hardware running accepted software that holds the key in force can propose.
- **An owner who takes no part is protected by the other owners' devices, not by KERI.** KERI
  lets owners who meet the threshold commit any next keys, so a rotation that lists a carried
  owner with another pair is accepted by keripy, and that owner can then never rotate. Every
  owner's device refuses to sign such a rotation (rule 6), and likewise one that reveals an
  owner's key beside a pair that owner did not bind with it. *Accepted by design:* owners who meet
  the threshold can remove any owner. *Known addition, not built:* a carried owner's device tells
  its person when a newer establishment event lists their place with a key or pair it did not
  make.
- **A carried owner keeps their pair, not their say.** Owners who meet the threshold can raise
  it, remove the carried owner, or hand the organisation over, without the carried owner's
  signature, and each changes what that owner can do. *Accepted by design:* the threshold in
  force governs every change, as KERI's next threshold does, and requiring every owner would
  make a lost owner impossible to remove. The alert named in the point above tells a carried
  owner of a removal once it is built.
- **A carried key counts for nothing only while no key is used twice.** An owner's device
  refuses a rotation that commits an owner who takes part to a key it lists or to a next key the
  event before committed to, so one that reveals an owner's key and commits to it again, or that
  lists a key or next digest an earlier establishment event used (rule 6). keri-go refuses only a key or next
  digest listed twice in one event, and keripy 1.3.6 refuses neither. So owners who meet the
  threshold, signing outside these devices, could commit to the digest of a key already in force
  and let that key count, or commit to a next key under another digest code, which a later
  Blake3-256 commitment to the same key does not show as the same. *Accepted by design:* only owners who meet the threshold can make such
  a rotation, and they can change the keys outright.
- **A device put back from an older backup forgets what it signed since.** The record of one
  rotation from each establishment event (rule 6) is in the device's store, so a device restored
  from a backup made before it signed has none for that event, and could sign a different
  rotation from it before
  the first is witnessed. Once the first is witnessed, rule 6 refuses the other, which no longer
  follows the end of the log. *Not built yet:* the device keeps that record where putting its
  store back from a backup cannot wind it back, a hardware monotonic counter or the platform's
  synced keychain, and refuses to sign from an event whose record its store has lost.
- **An owner who does not compare the code is not protected.** An owner's device checks that each
  owner brought in bound the keys listed for them to this change, and signs them in only where
  its person confirmed the comparison code (rule 6). That shows the identity is the person meant
  only if the person compares the whole code, every group, with the one the other person's phone
  shows, over a channel the organisation does not carry: one group alone is about 13 bits. A
  person who confirms without comparing, or compares
  over a channel the organisation's Identity Agent carries, could sign in an identity that
  Identity Agent made. *Accepted by design:* the comparison is the person's to make, and the
  screens say plainly what it is for.
- **An owner brought in is checked against the key log the ceremony's terms serve,** and the
  witnesses that log names are not asked again by the owners' devices. Somebody holding a key
  that identity has since retired, and a copy of its log cut short before the retiring rotation,
  could pass the check. *Not built yet:* each owner's device asks the witnesses the log names,
  as the organisation does when the person accepts. An identity an owner's device makes for one
  organisation names no witnesses, so for it there is nothing more to ask.
- **The attestation proves sealed hardware running accepted code, not which machine.** *Accepted
  by design:* which machine rests on the claim code, the owners agreeing to the offer, and the
  key signing the rotation.
- **A replacement keeps the identity and loses what the old machine's seed made:** its contacts,
  its assets' keys, its data. *Accepted by design:* only a backup carries them, and a machine with
  a backup is restored instead.
- **Removing an owner the remaining owners cannot outvote takes two ceremonies:** lower the
  threshold, then remove. *Not built yet:* the owner reader accepts the removed owner's
  revealed key in the removing rotation.
- **An owner's device that keeps no copy of the organisation's log cannot start a replacement.**
  A witness answers only a read that presents the inception. *Not built yet:* the device
  takes the inception from another owner's device, then the rest from the witnesses.
- **A replacing machine records the identity before the witnesses receipt the rotation,** as a
  founding does, and goes live then. *Not built yet:* wait for the receipts, as a restore does
  before it goes live.
- **A machine the log no longer lists signs for up to ten minutes more.** It reads the witnesses
  once per witnessing pass, at most every ten minutes, so after the owners replace or remove its
  key it can go on signing the organisation's daily work until the next pass. The witnesses refuse
  its interactions once they hold the rotation. *Not built yet:* the owners' devices tell the old
  machine when they publish such a rotation, and the machine asks the witnesses before it signs
  anything that leaves it.
- **A machine stops only on what its witnesses show it.** Where too few of them answer, or their
  copies contradict each other or the log kept here, it goes on signing; and a machine that is
  taken does not keep rule 10 at all. Neither is what protects the organisation: the witnesses
  refuse the old machine's interactions once they hold the owners' rotation, and a reader that
  asks them refuses its signatures too (a reader that does not is the next point). *Accepted by
  design:* a machine that stopped whenever its witnesses were out of reach would let anybody who
  keeps them from answering halt the organisation's daily work.
- **A reader takes an organisation's log as it is given** (ADR-021, "What a key log proves"). A
  key log proves who signed it, never that it is the newest, so whoever holds a key the owners
  have since retired, and a copy of the log cut short before the retiring rotation, can sign as
  the organisation to a reader that does not ask the witnesses. *Not built yet:* a reader asks the
  witnesses the log names for their newest event before it takes a key.
- **A witness covers only an identifier with one key in force** (ADR-072 Amendment 5): the
  identifier signs the declaration with that key. *Accepted by design:* a cover is asked only for a
  utility app's relay identifier, which has one key, and an organisation is witnessed as a contact,
  never covered. A covered identifier of several keys would sign the declaration to its signing
  threshold.
- **The judge of rule 13 is skipped where keripy is not installed.** Nothing in this repository
  sets `IA_REQUIRE_INDEPENDENT_CHECK=1`. *Not built yet:* the checks a change must pass run with
  keri 1.3.6 installed and that setting on, so a skipped judge fails them.
- **An organisation's backups open for one owner only:** the founding owner, or the owner who
  asked for a replacement. An owner brought in by a ceremony gives only their owner keys, so a
  backup is not sealed to them. *Not built yet:* each owner who accepts a ceremony, or signs a
  replacement, gives a backup seal key, and the machine seals its backups to every owner.
- **A replacing machine is not given its owner's encryption keys and address,** which a founding
  carries. It reaches its owner only once told them again. *Not built yet:* the request to
  replace carries them, signed, as a prepare does.
- **An owner's device signs no rotation of an organisation with more than 16 owners.** It tries
  every set of fewer than T owners against the next threshold. *Not built yet:* decide
  that from the weights without trying every set.
- **keripy releases before 1.3 refuse nested thresholds,** so they cannot read an organisation
  whose threshold is below its number of owners. The repository still allows keripy 1.1.17.
  *Not built yet:* raise the oldest keripy the repository allows to 1.3.6.
- **A sign-in's key log holds at most eight events** (`login.MaxKeyLogEvents`), so an
  organisation whose log is longer is not checked from a key log a sign-in carries. *Accepted by
  design:* the bound keeps anybody from making an Identity Agent check a long log on their
  behalf, and a longer log is read from the identity's introduction (`login.KeyFromOOBI`), as a
  site's and a signer's are.
- **A restore by approval waits up to 24 hours for the owner's device to sign** (ADR-029
  Amendment 12), or for the owners' ceremony where the owners must act together, with the identity
  imported and the machine answering as nobody. *Accepted by design:* it ends refused after that
  (`owner_did_not_sign`), abandons the ceremony it opened, and puts back what it wrote.
- **A machine that is taken signs as the organisation until its owners replace it:** anything an
  interaction event can anchor (credentials and their registries, delegation approvals,
  messaging keys), and sign-ins, messages and address records, whether an owner asked for them or
  not. The owners' rotation that replaces it supersedes the interactions after the newest
  establishment event; what it anchored before that event stands until the owners revoke it.
  *Accepted by design:* the machine is the organisation's signer of daily work, its key held in
  sealed hardware, and its owners change its keys.
- **Where T is half the owners or fewer, two sets of owners can each make a rotation.** Two sets
  that share no owner each meet the threshold, and each owner's device signs one rotation from
  an establishment event (rule 6), so two different rotations from one event can each be signed
  in full. Two sets that share an owner can only where that owner's device abandoned the first
  (rule 6), which it does only where the witnesses hold no establishment event after the one
  both follow. KERI's
  duplicity detection is the standard answer, and this core follows it: each witness keeps the
  first rotation it receives from an event, a reader that asks the witnesses takes a rotation only
  with receipts to the witness threshold (where that threshold is over half the witnesses, at
  most one of the two can reach it), and an Identity Agent that holds the organisation as a
  contact refuses it once a watcher shows it both (`identity-agent-core/watcher`). *Accepted by
  design:* any T owners acting together are the organisation, which is what a threshold of T
  means in KERI, so where T is half the owners or fewer two such sets can disagree. A threshold
  over half the owners rules this out at the cost of more owners having to act for any change;
  one of two, the usual case, is how an organisation survives a lost owner (the first point
  above). Which of two rotations each signed to the threshold stands is for the owners to
  settle: no rule of the protocol picks one.
- **A machine that held back a rotation can publish it after its owners abandon it.** Abandoning
  frees an owner's device, not the signature it gave (rule 6). A machine that kept a rotation
  the owners signed, without publishing it, can publish it once they have signed another from
  the same event, and the witnesses keep whichever they receive first, so the machine chooses
  which stands. The two are a duplicity, visible to any watcher that sees both, and an Identity
  Agent that holds the organisation as a contact refuses it once a watcher shows it both. Every
  rotation an owner's device signs from one event commits it to the same next keys, so the
  owners rotate again from whichever stands
  (`TestTheOwnersRotateAgainFromTheAbandonedRotationWhereTheMachinePublishesIt`), as long as the
  owners that rotation names meet its next threshold: the two may name different owners or
  thresholds, and the next change needs whoever the one that stands names, at its threshold.
  *Accepted by
  design:* in KERI a signature once given cannot be withdrawn, and the witnesses keep the first
  rotation from an event they receive, so no device can stop a rotation it signed from standing;
  what the device can do is commit its owner to the same next keys in both, which keeps the next
  change with the owners.
- **An organisation whose log names no witnesses abandons nothing.** Nobody but its machine can
  say that no later rotation is in force, so an owner's device abandons no rotation of it (rule
  6), and a change its machine never finishes leaves each owner's device that signed it unable
  to sign another from the same event. A machine may found an organisation that names no
  witnesses (decision 4, "How fresh the logs must be", above); only an owner identity must be
  witnessed (ADR-031 Amendment 1). *Not built yet:* an organisation is founded only once a
  witness holds its founding, as an owner identity is.
- **An owner's keys are theirs to share.** Nothing proves an owner holds their keys alone. An
  owner brought in signs with the key in force of their own identity, but the next pair they bind
  may be digests of keys somebody else holds, and any owner can give their keys to another
  person. Either way that person has the owner's say. *Accepted by design:* as in KERI, whoever
  holds a key controls what it signs; the comparison code shows which identity agreed, not who
  holds its keys afterwards. Which reuse of a key the devices refuse is in "A carried key counts
  for nothing only while no key is used twice", above.
- **An owner's post-quantum reserve cannot be revealed yet.** Revealing it needs a CESR code for
  a post-quantum key, which is not assigned (ADR-061 section 6), and the engine accepts no
  post-quantum key in an event's keys until one is. *Not built yet:* once the code is assigned,
  the owner lists its post-quantum key at its own place in the signing keys, in place of its
  classical key, and signs with a signature that carries two indexes (ADR-061 section 2): the
  index, its place in the event's keys (j+1 for owner place j where the event lists a machine
  key, j in a hand-over), and the ondex 2j'+1, where j' is its owner place in the event before,
  the place of the digest it opens. A classical key signs the same way at ondex 2j', which keri-go
  and keripy 1.3.6 accept with and without a machine key listed (`an-earlier-owner-removed`,
  index 1 and ondex 2; `handed-over-both-sign`, index 0 and ondex 0, index 1 and ondex 2). Neither
  takes a post-quantum key in an event's keys until the code is assigned. The next keys, the thresholds and the owner seals keep the layout of rule 4, and
  vectors for it are published with the code.
- **After a hand-over nothing in this core signs for the organisation.** The machine holds no
  key of it and signs no interaction, sign-in or message. KERI takes an interaction or a
  rotation the owners sign with their own keys to the threshold the hand-over set, but no
  owner's device makes or signs one yet, and no ceremony, replacement or recovery rotation is
  made from a log that lists no machine key. So through these devices the organisation can no longer anchor
  or revoke a credential, or list a machine key again. A reader that checks what the
  organisation signs against one key finds none unless one owner's key alone meets that
  threshold and no other owner's does ("the identity's signing key", above). So an owner's device
  refuses to sign a rotation that lists no machine key, whatever its person agreed to and on every
  route, a ceremony or a restore (rule 6, answered 409 with `code`
  `a_hand_over_is_not_signed_yet`), and owners keep the machine's key and change the owners
  instead. A ceremony asked to hand over is also refused when it is asked to start
  (`POST /api/owners/ceremony` with `hand_over`, answered 409 with `code`
  `a_hand_over_cannot_start_yet`), which only saves the owners a ceremony their devices would
  refuse: the machine decides whether a ceremony starts, so the devices' refusal is what holds.
  This core still reads and checks a handed-over log, which owners signing outside these devices
  can make. *Not built yet:* the owners' devices make and sign, together and to the hand-over's
  threshold, an interaction, and a rotation that lists a new machine key with that key's
  attestation (rule 9); a device may then sign a hand-over where its person agreed to one, and a
  ceremony may start one.
- **An interaction recorded while a change waits for its signatures stops that change.** The
  organisation's machine prepares a ceremony's rotation at the end of its log and holds it while
  the owners sign. An interaction the machine records after that (a credential issued or revoked,
  a registry, a delegation approved) takes that place in the log, and the held rotation would now
  set it aside. For a change of the owners, or a routine change of the machine's own key, each
  owner's device refuses the held rotation (rule 10, `interactions_set_aside_by_the_same_machine`),
  and the machine does not prepare the rotation again at the new end of the log. The ceremony is
  abandoned (`DELETE /api/owners/ceremony`) and begun again. An owner whose device signed the held
  rotation before the interaction has signed one rotation from that establishment event (rule 6),
  so their device signs the new one only once the earlier one can be abandoned (rule 6): 24 hours
  after it was signed, where the witnesses hold no later establishment event and the person
  confirms. Where the log names no witnesses, that is never (see "An organisation whose log names
  no witnesses abandons nothing"). A replacement and a restore are not affected: they set
  interactions aside by design. *Not built yet:* while no owner has signed, the machine prepares
  the rotation again at the end of its log when that end has moved; once the first owner has
  signed, it holds new interactions until the ceremony is finished or abandoned.
- **What a person agrees to on their device is what its front end shows them.** The device's
  core checks a rotation against the terms its front end records: the threshold, the owners added
  and removed, that it lists a machine key, and that it sets interactions aside only where it
  names a new machine key that a replacement or a restore proposes (rules 6 and 10). A front end that shows its person other terms than the
  ones it records is not caught by the core. *Accepted by design:* the front end and the core run
  on the same device for the same person, and the core cannot see a screen.

### What this amends

- **ADR-021**, "Only single-key identities are checked … every multi-key identity is refused." An
  identity of several keys is checked against its signing key, where it has one.
- **ADR-062**, decision 1: an address record "is judged against its first key alone", and a log
  whose keys need several signatures "is not supported". It is judged against the identity's
  signing key, and a log with none is refused.
- **ADR-029 Amendment 8**: "Any single owner restores", and `more_than_one_key` for every key
  state of several keys. See ADR-029 Amendment 12.
- **ADR-030 Amendment 2**'s owner keys for a hand-over's second rotation and its generation
  stages, and Amendment 3's two limits on an organisation not founded by the exchange and an
  invite minted after the organisation exists. See ADR-030 Amendment 5.
- **ADR-038 Amendment 2**'s prepare text. See ADR-038 Amendment 3.
- **ADR-061** section 3's sorted owner list and section 6's two-rotation layout. See ADR-061
  Amendment 6.

### What existing deployments must do

- **An organisation founded before this amendment is founded again by the exchange.** Its founding
  event must hold its owner's key, and nothing added later proves its owners were the same before
  that. Its credentials, grants and sign-ins are issued again from the new identifier.
- **The owner's device runs a build with this amendment before the claim,** because it makes the
  owner key then.
- **A second owner is added again** by the ceremony above.
- **A front end that signs a ceremony's rotation passes `machine_offer` on,** or the owner's device
  refuses every rotation that names a new machine key, **and passes `added` on,** or it refuses
  every rotation that brings an owner in.
- **An identity founded with one key and an owner seal at its inception keeps its owners.** Every
  rotation this Identity Agent makes of an identity whose log names owners anchors their seals
  again, in the same order (`POST /api/rotation`, and the recovery rotation of a restore), and
  the commit route and a recovery's signed rotation refuse a rotation of such an identity that
  names no owner. A break-glass rotation retires the old root, and the new root it founds names
  its owners (Amendment 1, item 6). A log already rotated without the seals before this
  amendment reads as owned by nobody under rule 7: it is founded again by the exchange, as the
  first point says.
