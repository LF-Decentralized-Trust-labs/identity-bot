# ADR-061 — Every key event is signed before it is added, including where the app holds the key

**Status:** Accepted
**Date:** 2026-10-31
**Amended:** 2026-11-06: the core's hash is compiled into the app, and on Windows the signer is the Artifact Signing certificate profile and an unsigned app relies on the hash (§7)
**Amended:** 2026-11-08: signing in place is not the only migration of events added unsigned; one added after the upgrade may be discarded where no witness can have seen it, while one marked at the upgrade is only ever signed in place (§3, ADR-044)
**Amended:** 2026-11-29: a recovery phrase is 12 words for a new identity, and a 24-word phrase stays valid; no key is stronger than the phrase (see "Amendment 1" at the end)
**Amended:** 2026-11-30: an identity founded by an exchange derives its classical and post-quantum keys at its own index and through its founding salt (§1, §6), and its founding anchors only the owner seal, its messaging keyset being anchored by a later event (§5); a break-glass new root of an identity that has owners names a fresh owner identity for each, which anchors its founding, and the old root's owners are no longer the default (§3) (see ADR-087 Amendment 1)
**Amended:** 2026-11-30: where an Identity Agent itself holds the key, it carries out section 10's recovery: it takes the witnessed log as section 9 combines copies, stops on duplicity, installs that log, and makes the recovery rotation itself from its tip (see "Amendment 2" at the end)
**Amended:** 2026-12-01: the seed the phrase produces takes the place of a seed the core made for itself before it was handed over, while nothing depends on that seed (see "Amendment 3" at the end)
**Amended:** 2026-12-01: a core records an identity only where the root seed it holds makes that identity's key, so the phrase's seed is handed over before a founding or a recovery; a person's device refuses a rotation its seed does not derive; a recovery phrase is 24 words and nothing else, which supersedes Amendment 1's 12; the move to a new phrase is not offered (see "Amendment 4" at the end)
**Amended:** 2026-12-07: an organisation's ceremony is one rotation; every owner who takes part holds an invite, the owners named now included; an owner who takes no part is carried forward; the machine's key leads and commits to nothing; owners keep the order the log names them in, and those brought in follow by identifier; an owner is removed by the owners who stay (see "Amendment 6" at the end)
**Amends:** ADR-044 (the paragraphs on rotations appended unsigned and on keys held by the app, and the sentence that signing is never split into a prepare and a commit), ADR-022 (how post-quantum pre-rotation is committed and revealed)
**Relates to:** ADR-016 (Witness protocol), ADR-029 (Backing up without the recovery phrase), ADR-031 (Who witnesses what), ADR-037 (One KERI engine on every platform), ADR-039 (A backup is of an identity), ADR-049 (One signing form), ADR-060 (One accepted string per spelling)

## Context

This section describes the code as it is before this decision.

**Today every rotation is added to the key log unsigned.** `Engine.Rotate` and
`RotateToMultisig` append through `extendByRotation`, which checks no
signature, and the rotation route stores whatever signature the caller sent,
which in practice is none. The event can reach witnesses in that state. A
verifier that checks signatures refuses the log from that event on. This holds
for every caller: the owner of a core-held identity, the multi-owner ceremony,
a recovery that rotates for a client, and the break-glass root rotation, which
was refused whole for exactly this reason until it was made to commit its three
events signed (section 3).

**An identity whose key the app holds can be founded and then nothing else.**
An app may keep the signing key, derived from the recovery phrase in its own
secure storage, while a core keeps the log: inside the app, beside it, or
elsewhere with the app as its front end. The core finds no key it can derive
(`identitySigningSeed` answers `errKeyElsewhere`), refuses a rotation with
`409 key_not_held_here` (`mayRotateHere`), and the engine refuses an
interaction it cannot have signed.

**The post-quantum commitment exists, for the core only.** Where the core holds
a root seed, founding writes `n = [classical digest, post-quantum digest]` with
`nt = "1"`, and each ordinary rotation renews it. The ML-DSA-65 key derives
from the core's root seed. For an identity whose key the app holds, that key
would be the core's, and revealing it alone meets the threshold: the core
could rotate the identity by itself. Today a recovery rotation and the
multi-owner ceremony drop the commitment altogether; section 6 changes that. Revealing the post-quantum key has
never been possible, because the CESR code table has no code for it.

**The app cannot check the core's messaging keys**, which founding anchors as an
`IA-HYBRID-1` keyset derived from the core's root seed. The app has no ML-DSA
or ML-KEM to recompute them, so a core holding a different seed can plant keys
of its own.

**The app cannot learn which key is in force on an Identity Agent on a rented machine.** It
reads `GET /api/identity` and `GET /api/kel`, which are owner routes, and to
sign as the owner it must first know which key is in force.

KERI's own client and agent split puts the pieces in the same places: the
client holds the keys and signs, the agent accepts only events that arrive
signed. What is missing is a way to have an event built without it being added,
and a way to add it only with its signatures.

## Decision

### 1. Every key comes from the phrase, on a path both sides share

The app and the core derive every key from the 64-byte BIP39 seed by SLIP-0010
for Ed25519 (`DerivePairwiseSeed` in `backup/crypto.go`,
`KeyManager.slip10Ed25519` in `packages/agent_client/lib/crypto/keys.dart`).
The derivation is SLIP-0010 for the Ed25519 curve, every step hardened:

- the master key and chain code are the left and right 32 bytes of
  HMAC-SHA512, keyed with the ASCII string `ed25519 seed`, over the 64-byte
  BIP39 seed;
- each step to index *i* (below 2^31) is HMAC-SHA512, keyed with the parent
  chain code, over the byte `0x00`, the 32-byte parent key, and *i* + 2^31 as
  four bytes big-endian; the left 32 bytes are the child key and the right 32
  its chain code;
- the 32-byte child key at the end of the path is the child seed.

Each child seed is a hardened child, so holding one reveals nothing about its
parent or its siblings. `backup/identity-key-vectors.json` is the reference:
every path below, for one fixed phrase, with the keys it must give.

| What | Path | Used |
|---|---|---|
| Classical signing key *j* | `m/44'/0'/0'/0'/j'` | committed by the establishment event at position *j* − 1, revealed by the one at position *j* (key 0 founds the identity) |
| Post-quantum next key, generation *j* | `m/44'/0'/0'/7000001'/j'` | committed by the establishment event at position *j*; revealed, if ever, by the one at position *j* + 1 |
| Post-quantum next key beside classical key *j* of a relationship (an owner's own device in an ownership change, section 6) | `m/44'/0'/0'/r'/(7000001+j)'`, *r* the relationship's index (superseded: see the note below) | committed by the ownership change that rotates the owner into classical key *j*; revealed, if ever, by the one after |
| Messaging keyset, generation *g* | `m/44'/0'/0'/7000002'/g'` | anchored at founding (*g* = 0); a later generation when messaging keys are replaced |

*Note (2026-12-03): the third row is superseded.* An owner's keys in an ownership change, classical and post-quantum, are now owner keys of their own, made by the key derivation contract (ADR-089, purpose 7) from the owner's identifier with the organisation, the post-quantum key of generation *j* beside the classical key of generation *j* (ADR-030 Amendment 2). Nothing new is made at `m/44'/0'/0'/r'/(7000001+j)'`. The identity's own keys, the other rows, do not change.

An establishment event's **position** is how many establishment events come
before it: founding is 0, the first rotation 1, and so on. Superseded
interactions do not change it. After a move to a new phrase (section 10),
positions count again from the rotation that made the move, which is position
0 of the new phrase. The establishment event at position *j* always
commits `n = [digest of classical key j+1, digest of post-quantum generation
j]`, whichever key it revealed, so both sides can say what any event commits
to from its position alone.

**Position is not the sequence number.** `s` is the event's sequence number in
the log: it counts every event, interactions included, never restarts, and is
the only number on the wire. Position is never written anywhere; it is how the
signer picks derivation indices. An example log:

| `s` | Event | Position | Reveals | Commits |
|---|---|---|---|---|
| 0 | founding | 0 | classical 0 | classical 1, post-quantum 0 |
| 1 | interaction | — | — | — |
| 2 | rotation | 1 | classical 1 | classical 2, post-quantum 1 |
| 3 | interaction | — | — | — |
| 4 | phrase move, step 1 | old 2, new 0 | old classical 2 | new classical 1, new post-quantum 0 |
| 5 | phrase move, step 2 | new 1 | new classical 1 | new classical 2, new post-quantum 1 |

The post-quantum path is the one the core already uses
(`postQuantumPreRotationAt`). The messaging path is new: the core used to
allocate a branch for messaging keys and record the number in a file, so a
restore without that file could not find them. New identities, whoever holds
their key, use the fixed branch. Section 8 covers identities founded earlier.

**The post-quantum digest is frozen.** A commitment opens only if the revealed
key is the exact text that was digested, so the preimage is fixed here and
never changes for a commitment once made:

- The ML-DSA-65 public key (FIPS 204, 1952 bytes) is generated from the 32-byte
  child seed by `circl`'s `mldsa65.NewKeyFromSeed`.
- It is encoded as CESR qb64 under code `2AAE`: one zero lead byte before the
  1952 bytes, 2608 characters in all (`iacrypto.MLDSA65VerkeyQB64`).
- The commitment is Blake3-256 over the UTF-8 bytes of that qb64 text, written
  as qb64 under code `E` (44 characters). `E` is CESR's code for a Blake3-256
  digest.

This is the digest KERI itself takes of a next key: keripy 1.3.6 computes the
same value (a `Diger` with code `Blake3_256` over the key's qb64 bytes; checked
while drafting), and the vectors below assert byte equality with keripy's
output for every key they hold.

`2AAE` is the code proposed for this key in the CESR specification; it is not
yet assigned. Until a code is assigned, the engine accepts no post-quantum key
in `k` at all, so nothing can put one on the wire that other verifiers cannot
read. Once one is assigned, the engine accepts that code everywhere, and
accepts a key encoded under `2AAE` exactly where it opens a commitment made
under `2AAE`, and nowhere else, so commitments already written stay openable
by this engine. Other implementations that know only the assigned code could
not read a `2AAE` key in `k`. So after assignment the identity's first rotation
reveals only its classical key and re-commits its post-quantum key under the
assigned code (section 6), and `2AAE` never appears on the wire.

`backup/identity-key-vectors.json` holds, for one fixed phrase: classical keys
0–2; post-quantum generations 0–2 with each public key's qb64 and its digest;
messaging generations 0–1 with each keyset's anchor. The core and the app are
both tested against it.

### 2. Nothing enters a key log unsigned, and every valid log is accepted

The engine has one way to add an event, and it checks signatures there for
every kind of event. The same checks are how it verifies any other identity's
log.

- **Founding:** the signatures satisfy `kt` over `k`, and the identifier is the
  event's own digest.
- **Rotation:** the signatures satisfy the new `kt` over `k`, and the entries of
  the prior `n` opened by keys that signed satisfy the prior `nt`. A rotation
  that reveals only some committed keys (a partial rotation) is valid when they
  meet the prior threshold. A rotation may also name keys the prior `n` did not
  commit to (an augmented rotation); their signatures count toward `kt` only.
- **Interaction:** the signatures satisfy the current `kt` over the current `k`.

**The prior commitment is always the last establishment event's.** A rotation
opens the `n` and `nt` of the most recent establishment event before it, never
those of an interaction it follows (an interaction has none).

**Verifying is not emitting.** As a verifier the engine accepts every log the
KERI specification allows, augmented rotations included, or it would not be
interoperable. What this Identity Agent's own signers emit is narrower:
section 5 never produces an augmented rotation. That narrowness lives in the
signer's checks, never in what the engine accepts.

**Signature codes.** Every controller signature is an indexed Ed25519
signature in one of three CESR forms, as keripy's indexing table defines them
(checked against keripy 1.3.6):

| Form | Code | Length | Carries |
|---|---|---|---|
| Both lists, same place | `A` | 88 characters | one index, used for `k` and the prior `n` |
| Both lists, different places | `2A` | 92 characters | an index into `k` and an ondex into the prior `n`, two characters each |
| Current list only | `B` (or `2B` for a large index) | 88 (92) characters | an index into `k`; opens nothing |

Revealing the post-quantum key alone (opening `n[1]` with
`k = [post-quantum key]`) is index 0, ondex 1, code `2A`; written as `A` it
would be checked against `n[0]` and fail. The post-quantum signature codes are
CESR's to assign (section 6). Test vectors for every form are in the engine's
conformance vectors and in `backup/identity-key-vectors.json`.

The engine, and every witness, check a rotation's signatures this way:

```
E      = the last establishment event before this rotation
opened = {}            # places in E.n opened by a valid signature
signed = {}            # places in k signed by a valid signature
for sig in signatures:
    index = index of sig;  P = k[index]       # refuse if outside k
    refuse unless sig verifies over the event bytes under P
    signed += {index}
    if sig carries an ondex (codes A, 2A; for A, ondex = index):
        D = Blake3-256 digest of P's qb64 text, as qb64 (section 1)
        if ondex is inside E.n and D == E.n[ondex]:
            opened += {ondex}                 # otherwise it opens nothing
                                              # and still counts toward kt
refuse unless kt is satisfied by signed
refuse unless E.nt is satisfied by opened
```

An interaction's signatures carry one index each:

```
K, KT  = k and kt of the last establishment event
signed = {}
for sig in signatures:
    index = index of sig     # code A or B (2A, 2B for a large index); any ondex is ignored
    P = K[index]             # refuse if outside K
    refuse unless sig verifies over the event bytes under P
    signed += {index}
refuse unless KT is satisfied by signed
```

Duplicate signatures for one place count once. This is keri-go's rule and
keripy 1.3.6's: a signature that opens nothing is not itself a fault, because
it may still count toward the new `kt`. As a verifier the engine drops a
signature that does not verify and judges the rest, as keripy does; what it
adds to a log it keeps carries no such signature (section 3).

**What the parser refuses.** In a production build an event is refused if any
key in `k`, or any signature, uses a CESR code the engine does not know, or has
the wrong length for its code. Test builds add the test-only table described
below and nothing else. The digests in `n` are opaque until a rotation opens
them: the engine checks only that each is a well-formed digest, so a
commitment to a post-quantum key is valid in production long before that key
could be revealed.

**What a witness receipt attests to.** In KERI a receipt is the witness's own
signature over the event's digest (`d`); it does not cover the controller's
signatures. So a signer confirms what a witness saw by the digest it receipted,
and the dual-index signatures of section 2 need no change to receipts. What a
witness must do differently is verify those signatures before it receipts, as
it verifies any other (section 2's procedure).

`extendByRotation` is removed. A core that holds the key signs through the same
path with its installed signer, and the first thing it persists for any event
is the event with its full signatures: a crash between building and adding
leaves nothing. The event record keeps a list of indexed signatures.

**What the engine accepts never depends on the stage setting of section 6.**
The setting changes what the app and core emit. The engine accepts every
threshold a valid log may contain, including `nt = "1"` with two commitments,
with no deadline. Which key codes it accepts follows only from what the CESR
specification has assigned (section 1), and changes only with a release of the
engine. Tests exercise a post-quantum key in `k` with a test-only CESR table
that treats `2AAE` as assigned; that table is compiled into test builds and
never into a production one.

### 3. The core prepares an event; the signer commits it signed

Two owner routes, closed to controllers, because a key event writes the state
that decides who the owner is (ADR-044). On a core with no identity, a founding
prepare and commit pass the same founding gate as `/api/inception`, and a
founding is refused while an identity exists.

**`GET /api/events/witnesses-for-a-founding`** answers who this Identity Agent
would name as the witnesses of a new root identity: each witness's key and the
address it is reached at, and the threshold, as `{"witnesses": [{"aid",
"address"}], "toad"}`. It is the owner's alone. An empty list is a real
answer: the identity would be founded unwitnessed. The app confirms each witness by its own signed answer (section 9) and names
those that answer in the founding it signs (section 5).

**`POST /api/events/prepare`** builds an event and returns its bytes. It adds
nothing to the log, keeps nothing, and sends the bytes to nobody but the caller.

```json
{
  "aid": "E…",                    // absent for a founding
  "t": "rot",                     // "icp" | "rot" | "ixn"
  "k": ["D…"], "kt": "1",         // founding and rotation
  "n": ["E…", "E…"], "nt": "1",
  "a": [],                        // anchors
  "owner_aid": "E…",              // founding only
  "owners": ["E…", "E…"],         // several owners: every owner's identifier
  "b": ["B…"], "bt": "2",         // founding: the witnesses
  "br": [], "ba": [], "bt": "2",  // rotation: witness changes and threshold
  "after": {"s": "4", "d": "E…"}  // rotation and interaction: the event this one follows
}
```

```json
{
  "raw_b64": "…",
  "hint": {"t": "rot", "i": "E…", "s": "5", "p": "E…", "d": "E…",
           "k": ["D…"], "kt": "1", "prior_n": ["E…", "E…"], "prior_nt": "1"}
}
```

`hint` is for display and diagnosis. Nothing signs on its strength: the signer
checks the bytes (section 5).

**`after`** names the event the new one follows, so `p` is that event's digest
and `s` is its sequence number plus one. A signer outside the core always
supplies it, from the key state it has verified itself (section 9), never
taking the core's tip on trust: a core that hid an establishment event would
otherwise get a competing one signed. Only the core's own internal path, for a
key it holds, defaults to its tip. For a
**recovery rotation** it may be the last establishment event, or any
interaction after it that is to be kept; the interactions after `after` up to
the tip are the ones the rotation supersedes. An `after` earlier than the last
establishment event, or a non-rotation with an `after` that is not the tip, is
refused (`409 tip_moved`, with the tip). A rotation whose keys cannot open the
`n` and `nt` of the last establishment event is refused here
(`422 not_committed`), whatever `after` names.

The founding request names its witnesses (`b`, `bt`): a set the app was
configured with, or one the person agreed to, which the core may propose
beforehand on its witness routes. The core composes no field of its own.

Prepare is a pure function of the request: KERI events carry no timestamp or
nonce, so preparing twice gives the same bytes.

**`POST /api/events/commit`** takes the event and its signatures:

```json
{ "raw_b64": "…", "sigs": ["AA…"] }
```

The core reads the event (refusing any value not in its one accepted spelling,
ADR-060), checks it belongs to this identity, and applies the section 2 rule
for its type:

- **`icp`:** only on a core with no identity (a founding is refused while one
  exists); signatures meet `kt` over `k`, and `i` is the event's digest.
- **`rot`:** `p` and `s` follow the tip or a valid recovery point; signatures
  meet the new `kt` and open the last establishment event's `n` to its `nt`.
- **`ixn`:** `p` and `s` follow the tip; signatures meet the current `kt` over
  the current `k`.

Then it adds the event, records the new key state, and starts sending it to
the witnesses through `witnessOwnLog`.

| Case | Answer |
|---|---|
| Added | `201 {"status": "recorded", "s", "d"}` |
| The same event is already at that place | `200 {"status": "already_recorded"}`; any further valid signature is kept |
| `p`/`s` follow neither the tip nor, for a rotation, a valid recovery point | `409 tip_moved`, with the tip |
| A different establishment event holds that place | `409 place_taken`, with its `s` and `d`; the refused event and its signatures are kept as evidence of duplicity |
| The log it would extend holds an event an earlier version added unsigned | `409 unsigned_history`, with those events' places in `unsigned`; they are signed in place first (`POST /api/events/signature`) |
| A signature does not verify, or a threshold is not met by a single-signer event | `400`; nothing is written |
| Thresholds partly met, for an event with several signers | `202 {"status": "waiting_for_signatures", "missing": …, "expires": …}` |

**`201` means added here and sent.** Receipts arrive asynchronously.
`GET /api/events/{s}/receipts` returns the receipts the core holds, as a
convenience. A signer outside the core does not take its word: it reads the
witnesses itself and verifies each receipt over the event's digest (section 4). A flow
that must not proceed until the event is established (anchoring a credential
on a rotation, say) waits until receipts meeting `bt` verify.

**Idempotency** is the event's digest: the same commit twice changes nothing.
**A replayed commit** is harmless, because the event authorises itself: it
carries its controller's signatures over its own bytes. **A stale prepare** is
caught at commit. **A commit that never comes** leaves the log as it was; what
remains is the signer's own record (section 4).

**Recovery rotation.** A rotation at `s` supersedes the interactions from `s`
to the tip when every event from the last establishment event onward is an
interaction, and `p` is the digest of the event at `s − 1` (the last
establishment event or a kept interaction). The core moves the superseded
interactions to a record of what was superseded, never deletes them, and sends
the witnesses the rotation. Witnesses apply it the same way (section 4). This
is how an owner whose current key was stolen undoes what the thief anchored,
and how the post-quantum reserve is used once a classical key is broken.

**Events with several signers** (an identity with several owners, a recovery
rotation for a client) use the same routes. The break-glass root rotation does
not: each of its three events has one signer, and it has two routes of its own
(see "Every other write path"). Each signer commits the same digest with its own signatures. The core holds
candidates by digest; more than one candidate may wait at a place, so one
signer cannot block another's proposal. A candidate is added when its own
signatures meet both the new `kt` and the prior `nt`. The other candidates at
that place are then dropped from the hold, and any that is a different
establishment event is kept, like a `place_taken` refusal, as evidence of
duplicity. Limits: at most 8 candidates per place and 32 per identity,
signatures per candidate no more than the keys that could sign it, and a
candidate expires after a configurable time (seven days by default, returned
in `expires`). Expiry drops the held candidate only. Nothing held ever reaches
a witness.

**Every other write path:**

- The founding, rotation and interaction routes stay for an identity whose key
  the core holds, and run prepare, the core's own signer, and commit
  internally. For a key held elsewhere they answer `409 key_not_held_here`,
  naming `/api/events/prepare` and `/api/events/commit`.
- The recovery rotation, the multi-owner ceremony and the break-glass root
  rotation run through prepare and commit, carry the post-quantum commitment
  (section 6), and add nothing until signed by the keys each event reveals.
  The break-glass root rotation writes three events: the new root's founding,
  the old root's rotation sealing it, and the new root's first interaction,
  which seals that rotation. The rotation follows the event the app names, the
  last establishment event or an interaction it keeps, and supersedes the
  interactions after it as a recovery rotation does (section 4), so the holder
  of a stolen key cannot block it by adding interactions. The new root is
  founded as an ordinary founding is: its witnesses and its owner default to
  the old root's when the app names none, so an owned identity is not left
  without its owner by a break-glass whose app names none; and the messaging
  keyset and the founding gate apply, the gate being the one
  `/api/events/commit` applies to an inception, taken under the same founding
  lock. The messaging keyset the app handed over for the old root is given to
  the new root only after the rest of the request has passed its checks, and
  once the new root's keyset is filed no copy and no replacement is left.
  `POST /api/recovery/root-aid-rotation/prepare` builds the three events and
  adds none; `POST /api/recovery/root-aid-rotation` takes all three signed, for
  a recovery session that exists. Nothing is written unless the checks pass.
  A run stopped part way is finished by sending the same signed request again,
  and nothing else finishes it: a second set prepared after the rotation the
  first already added would leave two roots the old root's log authorises. So
  the core keeps the signed request from the moment the run's first event is
  added, keyed by the old root, until the run completes. It offers the request
  back to the owner, and only the owner, as `unfinished` on
  `GET /api/recovery/root-aid-rotation/status`, so an app that lost its copy can
  send it again; and it refuses to prepare a new run for an identity that has
  one unfinished whose rotation is in the old root's log, saying to resend. A
  run that stopped before its rotation landed has authorised nothing, so a new
  prepare drops it and goes ahead. The continuity proof it leaves carries the
  old root's log up to and including the rotation, so a verifier holding only
  the proof checks that the rotation was signed by the key the old root
  committed to, at its threshold. It stays off behind `RootAIDRotationEnabled`.
- `POST /api/events/signature` attaches a signature to an event an earlier
  version added unsigned, and does nothing else. Those bytes are already in
  the log and may already be at witnesses, so signing them in place is the
  migration for them. *(Amended 2026-11-08: for an event marked at the upgrade it stays the only one:
  a marked event is never discarded. An event added unsigned after the upgrade, where the
  key is on another device and no witness can have seen it, may be discarded instead,
  ADR-044.)* The fence is on both sides:
  - **the core:** at upgrade, every event then in the log without a signature
    is marked as such, once. The route accepts only a marked event, only a
    signature that verifies over its stored bytes and meets the section 2 rule
    for its type, never creates an event or changes a field, and refuses every
    event added after the upgrade;
  - **the signer:** before signing a stored event, the app runs the section 5
    checks over the stored bytes, exactly as for a prepared event. If they are
    not the event this phrase would have produced, with no extra digest, key or
    anchor, it does not sign, and the person is shown the event instead.

  The route is removed in the first release that no longer upgrades directly
  from a version that could add events unsigned.
- `POST /api/identity/restore` installs a log on a core with no identity only
  after verifying the whole chain: every digest, every indexed signature,
  every pre-rotation opening and every threshold. It installs no seed.

### 4. The signer reserves a place before it signs

ADR-044 rejected a prepare and a commit for a device that signs through its own
core, because two signed events at one place would be duplicity. That holds for
that path. Here the rule is kept where the signature is made.

The app's record (`TheEventsThisDeviceSigned`, replacing
`TheEventsThisDeviceAskedFor`), per identity and sequence number, holds the
event's bytes, digest and prior digest, its signatures once made, and its
state: `reserved`, `signed`, `recorded` or `dead`.

1. **Reserve before signing.** The app writes `(identity, s, p, d, bytes)` to
   secure storage atomically, then signs. It refuses to sign a second digest
   at a reserved place. A crash between reserving and signing leaves a
   reservation for those exact bytes, which may be signed later and nothing
   else.
2. **Then record the signature, then commit.**
3. **Finish before starting.** Before preparing anything, the app commits any
   `signed` event again, byte for byte.
4. **A recovery rotation may supersede a pending interaction.** When the person
   asks for a recovery rotation, a reserved or signed interaction at a place
   the rotation will take is marked `dead`. This is not duplicity: KERI lets a
   rotation supersede interactions.
5. **The app sees its event reach the witnesses itself.** After a commit,
   whatever the core answered, the app reads the identity's witnesses and
   verifies their receipts over the event's digest. Any signed event of its own that
   the witnesses do not hold within a short wait, it sends them itself
   (`POST /witness/event`, ADR-016), so a core that answers `201` and forwards
   nothing cannot pin the identity. A signed event the app holds is portable:
   it can go to the witnesses, or to a new core.
6. **`place_taken` is confirmed before anything is given up.** The app asks
   the witnesses what they hold at that place, believing an answer only as a
   copy of the log that verifies from the founding. Only if so many hold a
   different event that the rest could not meet `bt` between them, and that
   event is one its own cannot supersede (an establishment event, or any event
   where its own is an interaction), is its own marked `dead`. If they do not,
   the core is withholding the event, and item 5 applies. A commit the core
   refuses for good is kept and shown to the person, and nothing else is
   signed at its place; it is let go only when the person decides to and the
   same count of witnesses shows they do not hold it.
7. **`tip_moved` is retried with care.** The app reads the key state again
   (section 9), checks every event it has not seen as it would before signing,
   and prepares again with `after` taken from that key state, at most three times with increasing
   delay. A place that keeps moving under it means the phrase is live on
   another device; signing stops and the person is told (section 10).

**What first-seen settles.** Duplicity is exactly this: two establishment
events with different digests at the same `s` in one identity's log. Witnesses
keep the one they saw first, and the other is evidence of it. A copy that is
merely shorter than another (a witness that has not caught up) is not
duplicity.
A rotation supersedes interactions at its place even when the interactions
were seen first. Two signed establishment events at one place can therefore
exist only where the same phrase is live on two devices at once and both
rotate.

### 5. The signer signs only bytes it has parsed and checked itself

The core supplies the bytes, so the signer checks the bytes, not anything said
beside them:

1. It decodes `raw_b64` with the engine's own parser, reached through `keymath`
   (section 7), never a Dart CESR parser.
2. It checks `d` is the digest of those bytes, as the engine computes it, and
   that `i` is `d` at founding.
3. It compares every field, `v`, `t`, `i`, `s`, `p`, `d`, `k`, `kt`, `n`, `nt`,
   `a`, `b`, `bt`, `c`, `br`, `ba`, to the value it expects, and requires that
   the event has no other field.
4. It signs those same bytes, with the indices section 2 gives.

**The rule:** every field equals what this signer derived from its phrase, the
`after` it chose from its verified key state (section 9), and what the person
asked for. `p` is `after`'s digest and `s` its sequence number plus one. There
are no allowances for an extra digest or an extra anchor, so a core that holds
a different seed, or none, cannot add a key of its own, and no proof that the
core holds the phrase's seed is needed.

**A founding's `b` and `bt` are what the app confirmed.** The app asks the core
for the witnesses it would name (`GET /api/events/witnesses-for-a-founding`,
section 3) and names only those that answer, each by its own signed answer to a
fresh nonce under the key it is named by. A witness that does not answer, or
answers with another key, is left out and `bt` is lowered to what remains,
never above the count. Where none answers, or the core proposes none, the
founding names none, the caller is told so, and the identity's key state is
read as uncorroborated (section 9). The app sends the founding to its witnesses
itself and counts only receipts that verify, as for any other event.

**"No other field" is this project's choice, not KERI's.** KERI does not
require a signer to refuse fields it did not expect; this signer does, because
a field it cannot judge is one it should not authorise. When a KERI version
adds a field an event may carry, the signer is updated deliberately to know
what that field should hold, and until then refuses events that carry it.

The cases, for an identity with one owner. *j* is the position of the event
being signed (section 1), and *P(x)* is the digest of key *x*.

- **Founding** (position 0): `k = [classical 0]`, `kt = "1"`,
  `n = [P(classical 1), P(post-quantum 0)]`, `nt = "1"`, `c = []`, `b` and `bt`
  as the founding request named, and anchors exactly `[owner seal]` (when an
  owner was asked for) followed by the messaging keyset of generation 0. Any
  configuration trait is refused, including establishment-only (`EO`),
  do-not-delegate (`DND`) and no-backers (`NB`).
- **Routine rotation** (position *j*): `k = [classical j]`, `kt = "1"`,
  `n = [P(classical j+1), P(post-quantum j)]`, `nt = "1"`; `br`, `ba`, `bt` and
  `a` exactly as asked. Signature index 0, prior index 0.
- **Post-quantum reserve reveal** (position *j*; only behind the stage setting,
  section 6): `k = [post-quantum j−1]`, `kt = "1"`,
  `n = [P(classical j+1), P(post-quantum j)]`, `nt = "1"`. Signature index 0,
  prior index 1. Classical key *j*, committed and never revealed, is skipped
  for good.
- **First stage-two rotation** (position *j*; behind the setting, and only
  after the re-commit rotation of section 6):
  `k = [classical j, post-quantum j−1]`, `kt = "2"`,
  `n = [P(classical j+1), P(post-quantum j)]`, `nt = "2"`. Signatures index 0
  prior 0, and index 1 prior 1. It opens both entries of the prior `n`, which
  meets the prior `nt = "1"`.
- **Later stage-two rotations:** the same shape; the prior `nt = "2"` is met
  only because both entries are opened.
- **Recovery rotation:** the fields of whichever rotation above applies at
  position *j*, with `p` and `s` from the `after` the signer chose (the last
  establishment event or a kept interaction). It opens the last establishment
  event's `n`.
- **Moving to a new phrase:** the two rotations section 10 writes out field by
  field. In step 1, `k` holds the old phrase's key and `n` the new phrase's
  digests; the signer derives both from the two phrases it holds at that
  moment.
- **Interaction:** exactly the anchors asked for. In stage two it is signed by
  both keys in force.

**For an event with several signers** (several owners, a recovery for a
client), each signer checks what is its own and
what was agreed. The prepare request names every owner's identifier (`owners`).
In the ceremony each owner gives the others its current key and its next
classical and post-quantum digests, and each signer keeps every owner's in its
own record. So it sorts the owner list, computes section 6's layout itself and
checks `k` and `n` whole, rather than taking any of it from the core:

- `k` and `n` are exactly every owner's agreed key and digests at the places
  section 6's layout gives them, and its own are those its phrase derives. A
  signer that checked only its own places would sign an event in which the
  core had replaced an owner who is not signing, which an "any two of three"
  threshold lets through;
- no key or digest appears twice;
- `kt` and `nt` are those the ceremony agreed;
- `a`, `b`, `bt`, `br`, `ba` and `c` are as agreed, and every other field
  follows the rule above.

Every signer checks the same bytes and signs the same digest.

Where the event goes (`s` and `p`) is not taken from the core either, as
section 9 says of any signer outside it. An owner's device invited into an
organisation's ceremony reads the organisation's log from the address the
invitation named, verifies it (`drivers.VerifiedLogOf`), and has the witnesses
that log names, found in its own registry, confirm it holds the whole history
(`witness.Corroborate`); it signs a first rotation only at the place after that
log's last event. One witness holding the whole history is enough to place it,
and one that holds more, a different event or a signed rival refuses it; asking
for the log's full threshold would stop a phone signing whenever one witness is
down, and several witnesses lying together is what duplicity detection is for.
A log that never named witnesses has nobody else to ask, and its
verified copy places the event; one that named witnesses and names none now is
refused, since an organisation holding its own keys can write a branch that
cuts them all. The device keeps the event it signed at each
place and signs no other there, and a hand-over's second rotation is placed by
the first one the device signed.

An identity founded earlier, whose `n` names only the classical key, gains its
post-quantum commitment at its next rotation.

### 6. Post-quantum pre-rotation, in two stages

**Stage one, from this decision.** Every establishment event commits
`n = [classical next, post-quantum next]` with `nt = "1"`, both derived by
whoever holds the phrase. This includes the recovery rotation and the
break-glass root rotation. A routine rotation
reveals the classical key alone, which meets the threshold, and commits to a
fresh pair. The post-quantum key is a reserve: a rotation revealing it alone
also meets the threshold (index 0, prior index 1, section 2). That reveal needs
an assigned code, so in stage one it is built and tested, and is never
published.

**With several owners** the same `nt = "1"` over the whole `n` would let one
owner's post-quantum reserve meet the whole identity's threshold. So in the
multi-owner ceremony each owner supplies their own next classical and
post-quantum digests, and `kt` and `nt` stay the ceremony's own thresholds,
written so that an owner's two commitments count once, for that owner.

*What an owner's device sends is derived, not chosen.* On accepting, the device
sends the digests of its classical key *j* and its post-quantum key *j* (table in
section 1) for *j* = 1, and for *j* = 2 in a hand-over. It will sign a rotation
that reveals its key only if that rotation's `n` carries the digests it would
derive itself for the generation after, both of them, so a core cannot drop an
owner's post-quantum commitment or swap in one of its own. The post-quantum
key of an owner is a different secret from its classical key and from the
identity's own post-quantum key.

*A ceremony that keeps the identity's own key* gives the identity's own share
the same two commitments. Its group in `n` leads, ahead of the owners': the
digest of its classical next key and the post-quantum digest derived for the
generation the rotation goes into (the identity's key generation plus one, as
an ordinary rotation derives it). The ceremony's terms name both digests, as
`own_next_digests`, and each owner's device builds the whole of `n` from them
and from what it recorded of the owners, so an event whose `n` differs from
the terms is refused. The same core writes the terms and the event, and only
the identity can derive its own digests, so nobody else can check that these
are the identity's real ones; the share is the identity's own, and a wrong
digest there costs only the identity. A device does refuse own digests that
number more than two, or that repeat a digest anywhere in `n`, so none can
give an owner a second share. In a hand-over there is no such
share, so the terms name none. Where the post-quantum digest cannot be derived
the share commits its classical digest alone, as an ordinary rotation does.

*The layout is fixed, so every signer can check it.* The owners are ordered by
their identifiers, compared as ASCII strings, ascending. Owner *i* (from 0) is
placed as follows, in a hand-over and in a ceremony that keeps the identity's own
key alike, except where the text says which.

The first rotation:

- `k` is the identity's own key, then each owner's current classical key, so
  owner *i* is at `k[i+1]`. The identity's own key leads in every ceremony: it is
  the key the last event committed to, and no verifier accepts a rotation
  without it. It signs at index 0.
- `n` is, in a ceremony that keeps the identity's own key, the identity's own
  group of one or two digests first, then each owner's group in order: that
  owner's next classical digest, then its next post-quantum digest where its
  device sent one. A hand-over has no identity group and `n` starts with owner 0.
- Owner *i* signs at index *i*+1 and is current-only: its key was not committed
  to by the last event, so its signature carries no ondex.

The second rotation, which only a hand-over has:

- `k` is one revealed classical key per owner, in order, so owner *i* is at
  `k[i]`, and `n` is each owner's own next group in order, as that owner named
  it for after the hand-over. The identity's own key does not appear.
- Owner *i* signs at index *i*, and its ondex is the position, in the first
  rotation's `n`, of the classical digest it committed there: the number of
  digests ahead of its group. When every owner before it committed two digests
  that is 2*i*, so index and ondex are equal only for owner 0 and differ for
  every later owner (code `A` for owner 0, `2A` for the others).

*Interim note.* The post-quantum stage two of this section (below), which
reveals both an owner's classical and its post-quantum key (`k[2i]`,
`k[2i+1]`, index and ondex equal), is not what an ownership ceremony emits
today. Tried: revealing both keys per owner in the ceremony's second rotation.
Switched because no CESR code is assigned for a post-quantum public key or its
indexed signature (the post-quantum stage two below states this), so such an event
cannot be written. The
canonical path for now is the classical-only second rotation above. When codes
are assigned, a ceremony's second rotation reveals two keys per owner and an
implementation that reads either layout will need to tell them apart by the
codes in the signatures.

An owner's device that accepts with no post-quantum digest is held to its
classical key alone in the next-keys threshold. Because the signing side
requires the post-quantum commitment the Identity Agent derives for that owner
to be present in the event it is asked to sign, such a device would then refuse
to sign any first rotation this core offers; a device that is to sign here
therefore sends a post-quantum digest, though the acceptance check does not
require one.

*The thresholds*, exactly as keripy 1.3.6 serialises them (generated with its
`Tholder` and checked against which signers satisfy them):

| Owners | Stage | `kt` | `nt` |
|---|---|---|---|
| two, both must act | one | `"2"` | `[["1", "1"], ["1", "1"]]` |
| two, both must act | two | `[["1/2", "1/2"], ["1/2", "1/2"]]` | `[["1/2", "1/2"], ["1/2", "1/2"]]` |
| three, any two | one | `"2"` | `[{"1/2": ["1", "1"]}, {"1/2": ["1", "1"]}, {"1/2": ["1", "1"]}]` |
| three, any two | two | `[{"1/2": ["1/2", "1/2"]}, {"1/2": ["1/2", "1/2"]}, {"1/2": ["1/2", "1/2"]}]` | the same as `kt` |

Each inner list belongs to one owner, in order. Where every owner must act,
one clause per owner is enough: each clause needs one of that owner's keys in
stage one, both in stage two. Where only some owners must act, each owner is a
nested clause (`{"weight": [...]}`) carrying that owner's weight and satisfied
by their own keys. Checked with keripy 1.3.6: in the three-owner stage-one
case, owner 0's two keys alone do not meet `nt`, and owner 0's classical key
with owner 2's post-quantum key do. The nested form needs a keripy recent
enough to read it (1.3.6 does; 1.1.17 refuses it), which is why the
every-owner case uses the plain form.

Stage one protects the next keys: they sit behind Blake3-256 digests, which a
quantum computer cannot invert. Two things it does not protect:

- **The key in force once revealed.** A quantum attacker can recover an Ed25519
  private key from the public key, and so sign interactions with it.
- **The rotation that reveals it.** The moment a rotation reveals classical key
  *j*, the same attacker can sign a second rotation at the same `s`, with the
  same `k` and a different `n` of its own. That is duplicity between two
  establishment events, settled only by which the witnesses saw first.

**Stage two** closes both. A rotation reveals both committed keys,
`k = [classical, post-quantum]` with `kt = "2"`, and commits
`n = [classical next, post-quantum next]` with `nt = "2"`. The first such
rotation is valid under stage one's `nt = "1"` (it opens both entries, which
also meets a threshold of one). From then on every event and every rotation
needs both signatures: the "both must verify" rule of ADR-022, enforced by the
identity's own thresholds rather than by our verifier.

Stage two starts only when the CESR specification assigns codes for an
ML-DSA-65 public key and for its indexed signatures (the proposals are CESR
pull request #165 and issue #171), and both are merged. Until then the full
stage-two path is built and tested behind one setting that is off. Turning it
on changes what is emitted, never what is accepted (section 2).

**The first rotation after assignment re-commits.** Once a release knows the
assigned codes, an identity's next rotation is a routine one: `k = [classical
j]`, opening `n[0]`, committing `n[1]` under the assigned code. Only once that
rotation is witnessed may a post-quantum key be revealed, by a reserve reveal
or a stage-two rotation. So the key that is revealed was committed under the
assigned code, and `2AAE` never appears in `k`.

**The rotate-in path, and who can follow it.** An identity is quantum ready
only if a post-quantum key can actually be rotated in once the codes exist.

- **Every implementation that knows the assigned code** can follow the path
  above: a classical re-commit, then a reveal of a key committed under that
  code. This is the path the design uses.
- **A commitment made under `2AAE`**, if CESR assigns a different code, can be
  opened by this engine and by no implementation that knows only the assigned
  code. The app opens one only in an emergency (Ed25519 broken before the
  re-commit rotation could be made), knowing that other implementations will
  refuse the log from that event on. If CESR assigns `2AAE` itself, those
  commitments open everywhere.

Three things are held fixed and tested so the path stays real: the digest
preimage (section 1), this engine's opening of commitments already written
under `2AAE` (section 1), and its acceptance of a rotation that opens `n[1]` and
of the first rotation revealing both keys (section 2).

`nt = "2"` is not used in stage one: every rotation would then have to reveal
the post-quantum key, which cannot be published, so no identity could rotate.

### 7. The app computes with the core's own code, compiled into the app

The app needs ML-DSA-65 key generation from a seed and signing, ML-KEM-768 key
generation from a seed (for the messaging keyset), and the engine's parser and
digest (section 5). The rule against hand-rolled cryptography rules out writing
any of them. The options:

- **A Dart package.** Several exist: pure-Dart ports and wrappers of C
  libraries, most new, each with one maintainer and no independent review. Each
  is a second implementation that must agree with the core's to the byte, the
  divergence ADR-037 removed a whole engine to end.
- **A C library through the app's FFI** (liboqs, or the ML-DSA implementation it
  uses). Better reviewed, though liboqs advises against production use. Still a
  second implementation, plus a C build for four platforms.
- **The core's HTTP API, handed the seed for a moment.** Rejected. The core may
  be elsewhere, and handing a machine somebody else operates the seed gives the
  identity away (ADR-029). A local core is still a long-running process with a
  listening port and storage of its own.
- **The core's own Go code, compiled into the app.** Chosen. A small Go
  package, `keymath`, wraps what the core already uses: `circl` ML-DSA-65 and
  ML-KEM-768, the CESR encoding and Blake3 digests in `iacrypto`, and the
  engine's event parser. It imports no network or storage package. It takes a
  32-byte child seed, never the root, and returns a public key, digest,
  signature, anchor, or a parsed and digest-checked event. On iOS and Android
  it is exported by the core library linked into the app, and runs in the
  app's process. On macOS and Windows the app runs the bundled core binary as a
  one-shot `keymath` command: the request goes in on standard input, the answer
  comes out on standard output, and the process exits. No port opens and
  nothing is written to disk.

**It is still app-held.** A key is app-held when its seed stays in the app's
custody: in its secure storage at rest, and only in memory the app controls
while in use, never on a network and never in a process that outlives the
call. Standard input to a child process is an anonymous pipe that only the two
processes can read, unlike a command-line argument, which any process can.

**The binary is checked before it is run.** On macOS the app checks that the
`keymath` binary carries a valid code signature by the same signer as the app;
on Windows, a valid Authenticode signature by the same signer where the app is
itself signed; and on both, a hash recorded at build time. If a check fails the
app does not run it and reports an error; there is no fallback. On iOS and
Android `keymath` is linked into the app's own signed binary.

**Amended 2026-11-06: the hash is compiled in, and on Windows an unsigned app
relies on it alone.** The hash is compiled into the app
(`IDENTITY_AGENT_CORE_SHA256`), so a build signs the binary first and builds the
app with the hash of that signed binary, and never signs the binary again. On
Windows the same signer is the same certificate profile where the signer is
Azure Artifact Signing, whose certificates last three days and are replaced
daily: the profile's durable identity value, an EKU under 1.3.6.1.4.1.311.97,
taken only from a certificate Microsoft issued with the Artifact Signing
marker. Any other certificate is compared whole. Such a signature carries an
RFC 3161 timestamp, or it stops verifying when its certificate expires. A
Windows app with no Authenticode signature at all runs the binary on its hash
alone: on Windows the hash lives in the app's compiled Dart code, which
Authenticode does not cover even in a signed app, so the signer check adds
nothing there that the hash does not. A Windows app whose own signature does
not verify runs nothing.

**Seeds are held as briefly as the platform allows.** The app zeroes every
buffer holding a seed or child seed after use, and `keymath` zeroes its copies.
Go's garbage collector may have copied a buffer before it is zeroed, and Dart's
may too, so zeroing is a reduction, not a guarantee. The one-shot command ends
with its process, which releases everything it held. Memory locking is used
only where a platform supports it without native code of our own; it is not
claimed elsewhere. Seeds, child seeds, signatures and `keymath`'s input are
never logged, written to a crash report, or echoed in an error.

There is one implementation of each algorithm, so the app and the core agree
by construction, and the shared vectors prove it on each platform. `keymath`
replaces `cmd/mldsa-cli`, which takes its seed on the command line.

### 8. The app chooses the messaging keys; the core holds them

The core receives messages for the identity while the app is closed, so it
holds the messaging keys' private halves. The app chooses them:

1. It derives the messaging seed for generation *g* and computes the keyset's
   anchor with `keymath`.
2. It hands the core that seed on `POST /api/keystore/messaging-seed`, an owner
   route closed to controllers. The core derives the keyset, stores the seed
   with the protection it gives a root seed, and returns the anchor it derived;
   the app compares the two.
3. It prepares the founding (or, for a later generation, an interaction)
   anchoring exactly that keyset, checks it (section 5) and commits it.

At commit the core refuses an anchor of a keyset it does not hold. The
messaging seed is a hardened child: it lets the core read and sign messages for
the identity, which is its job, and gives it no part of the signing or
pre-rotation keys.

**Identities founded before the fixed branch** keep the keyset their founding
anchored, at the branch their record names, until it is replaced. The app
replaces it with an interaction anchoring generation 0 of the fixed branch,
after handing the core that seed; the latest anchored keyset is the one the
identity is reached on. The same interaction replaces the keys at any other
time: after a move to a new phrase (section 10), at once, since the old
phrase derives the old keys. The core holds one replacement aside per
identity until the interaction anchoring it is committed, and an event
anchors one keyset at most. The earlier keys still open messages sent to them
while counterparties have not yet read the replacement: until it is witnessed
and for a grace period of 30 days after the replacement, then they are
forgotten. For an app-held identity whose earlier keyset came from a core's own
seed, this is the step that takes those keys out of use.

### 9. The signer learns the key in force without asking an owner route

The app keeps its identity's identifier in its own storage, from founding or
recovery; it is public. It has three sources for the key in force, in order:

1. **Its own record** (section 4). Only a holder of this phrase can add an
   establishment event, so the highest establishment the app recorded is the
   key in force unless the phrase has been used elsewhere.
2. **The identity's witnesses' copies of the log** (ADR-031), from enough of
   them to meet `bt`, read on their public routes.
3. **The Identity Agent's discovery record** at its public address.

Every copy from sources 2 and 3 is checked on the app's own device by the
engine's code through `keymath` (section 7, `verify_log`): it verifies the log
from its founding as section 2 does and reports, for every event, its place,
digest and type and the keys, commitments and witnesses in force after it. It
is the same check `POST /public/key-state` makes, through one implementation
(`drivers.VerifiedLogOf`); the route is for parties without `keymath`, and an
app does not ask a core to judge copies of its own log. A witness's copy counts
only when it ends on the event whose digest that witness signed in its answer
to a fresh nonce. The anchored messaging keysets are read from the same copies
when they are needed: on recovery (section 10) and when keysets migrate
(section 8).

**How copies are combined.**

- **Duplicity:** two verified copies hold establishment events with different
  digests at the same `s`. Signing stops and the person is shown both.
- **A prefix is consistent.** A copy that stops earlier than another, and
  agrees with it as far as it goes, is a copy that has not caught up.
- **Quorum:** among copies with no duplicity between them, the app takes the
  longest chain of establishment events that copies from enough witnesses to
  meet `bt` hold, then the longest run of interactions after it.

A rotation in one copy where another holds an interaction is not duplicity: a
recovery rotation replaces interactions, and the copy holding the interaction
has not caught up. An establishment event this device made must stand in the
history chosen, and a copy that does not reach it is behind this device: both
stop signing. So does an establishment event any copy holds after the one
chosen that too few witnesses hold to say whether it is in force, and, once
this phrase's keys are in force, one revealing a key that is not this
phrase's. An establishment event the app did not sign and does not recognise
also stops signing until the person has looked at it. The key state that
results is what the app takes `after` from.

Only a key state enough witnesses corroborate is written into the app's own
record. Where no witness can be read at all (an identity founded before the
app kept witness addresses), the Identity Agent's own copy may be used for the
operation in hand, marked uncorroborated, and is never recorded as if the app
had made it. So is a log whose newest establishment event names no witnesses:
there is none to hold it, so holding it with "enough" of none is not
corroboration, and such a log is never recovered from the core's copy alone.

The app reads the witnesses when its own record cannot answer: on first use,
after recovery, after a commit whose outcome it has to confirm, and when an
Identity Agent refuses a signature as stale. It does not read them before every
signature.

An owner signature names the establishment event it was made under, by
sequence number and digest, as KERI's signatures by a transferable identifier
do. An Identity Agent refuses one made under an earlier establishment with
`401 stale_key_state`, which tells the signer nothing beyond what it claimed;
the app reads the key state again. That also settles a rotation whose commit
answer was lost: the app reads, it does not guess.

Where the core is local, it both keeps the log and checks copies of it. That is
not circular in a way that matters: it runs in the app's process or under the
same user, and source 1 is what guards against a core adding events of its own.

### 10. Recovering from the phrase, and leaving a phrase behind

**Recovery onto a new device** needs the phrase and one public locator: the
identifier, a backup archive (ADR-029, ADR-039), or the address of an Identity
Agent that keeps the log. The identifier depends on the witnesses the core
chose at founding, so the phrase alone does not determine it.

1. The app reads the log from enough witnesses to meet `bt` and, where given,
   from the Identity Agent, has its local core verify each copy, and combines
   them as section 9 does: duplicity (different establishment digests at one
   `s`) stops recovery and shows the person both; otherwise it takes the
   longest establishment chain a `bt` quorum holds, then the longest run of
   interactions after it.
2. It checks every establishment event from the last phrase move onward names
   this phrase's keys at consecutive indices and commits to this phrase's next
   keys, and finds the key in force *j* and the messaging generation *g* by
   matching what it derives.
3. It installs the log in its new core (`POST /api/identity/restore`, which
   verifies the whole chain) and hands that core the messaging seed for *g*.
4. Its record starts from the log's tip.

**The phrase is the root of every key.** Every future key derives from it, so
rotating protects against losing one key, not the phrase or a device holding
its seed. A second device that still holds the phrase is not shut out by any
rotation. Where the phrase or such a device may be in somebody else's hands,
the person moves the identity to a **new phrase**, in two rotations:

1. At old-phrase position *j*: `k = [old phrase's classical key j]` (opening
   the prior `n[0]`), `kt = "1"`, `n = [digest of new phrase classical key 1,
   digest of new phrase post-quantum generation 0]`, `nt = "1"`. This is
   position 0 of the new phrase. The new phrase's key does not appear in `k`;
   it was never committed to.
2. At new-phrase position 1: `k = [new phrase classical key 1]` (opening
   `n[0]` of step 1), `kt = "1"`, `n = [digest of new phrase classical key 2,
   digest of new phrase post-quantum generation 1]`, `nt = "1"`.

Between the two, the old phrase's key is still the key in force: a holder of
the old seed can sign interactions, and cannot rotate, since it does not hold
the new `n`. Step 2 is made as a recovery rotation that supersedes any such
interactions. Until step 1 is witnessed, a holder of the old seed can race it
with a competing rotation, and first-seen between establishment events decides;
doing step 1 at once is the defence. Key-in-force reading accepts establishment
events before a move that name keys of another phrase, provided the chain from
the move onward is this phrase's.

### 11. Platforms

The capability applies to every platform where an app holds an identity's key:
macOS, Windows, iOS and Android. All four get the code in the same change. The
core work is shared Go. `keymath` reaches the app in two forms over one Go
package: linked into the app on iOS and Android, the checked one-shot command
on macOS and Windows. The shared vectors and the end-to-end flow are run on
each platform before it is called working there; one the change cannot yet be
run on is reported as untested there, with what would prove it.

### 12. What other KERI implementations see

The key events are standard KERI. That is a claim the build proves rather than
assumes: stock keripy validates a full test log of every event shape this
design produces, from founding onward, and keriox validates the shapes the
engine's existing harness already gives it. Each statement below about other
implementations holds to the extent those checks pass; the build fails if they
do not.

- **Standard, and checked against keripy:** founding with two next-key
  commitments; routine rotation; partial rotation; recovery rotation
  superseding interactions, both from the last establishment event and from a
  kept interaction; multi-owner rotation with the thresholds of section 6;
  the two rotations of a phrase move; interactions; indexed controller
  signatures in the `A`, `2A` and `B` forms; witness receipts.
- **Where dual-index signatures appear on the wire:** in multi-owner rotations
  (every owner after the first) and, once codes are assigned, in a
  post-quantum reserve reveal. A single-owner routine rotation uses `A`.
- **Not checked against keriox, a stated limitation:** the nested thresholds
  of section 6. Nothing here claims keriox reads them; they are checked there
  once keriox supports them.
- **Thresholds that need a recent keripy:** the nested form used when only
  some owners must act. keripy 1.3.6 reads it; 1.1.17 does not.
- **This Identity Agent's own API, not protocol:** `/api/events/prepare`,
  `/api/events/commit`, `/api/events/{s}/receipts`,
  `/api/keystore/messaging-seed`, `/api/identity/restore` and
  `/public/key-state`. Another implementation never needs them to verify
  anything; they are how this software builds and stores events.
- **This project's own conventions, carried inside standard fields:**
  - the `IA-HYBRID-1` messaging keyset anchor (`{"ia", "ka", "sa"}`) is not one
    of KERI's defined seal types. To any other implementation it is ordinary
    data in an event's anchor list, covered by the event's digest and
    signatures like anything else there;
    this project tells it from any other anchor by one rule (added 2026-11-07):
    the anchor is a JSON object whose member named exactly `ia` (case-sensitive,
    so `IA` is a different member and does not count) is the string
    `IA-HYBRID-1`, compared exactly. The core decides this in one place,
    `iacrypto.IsKeysetSeal`, and every reader of anchors asks it;
  - the derivation paths and positions of section 1 decide which keys are used,
    and nobody else needs to know them;
  - the owner signature that names its establishment event is this project's
    request-signing form (ADR-049), not a KERI message;
  - how events travel to witnesses (ADR-016) is this project's; the events and
    the receipts are KERI's.
- **Not on the wire until CESR assigns it:** no post-quantum key or signature
  code appears in any published event. `2AAE` exists only inside the text a
  next-key digest was taken over, and a digest does not reveal it. After
  assignment the re-commit rotation of section 6 keeps it off the wire for
  good, except in the emergency section 6 names.
- **Narrower in what it emits, never in what it accepts:** this Identity
  Agent's signers never produce an augmented rotation (a key in `k` the prior
  `n` did not commit to). As a verifier the engine accepts one wherever KERI
  does (section 2).
- **Local records, never sent:** the record of superseded interactions, the
  duplicity evidence kept from `place_taken` and dropped candidates, and the
  app's record of what it reserved and signed.

## Consequences

- No event enters a key log, or reaches a witness, without the signatures its
  keys require. That covers founding, rotation, interaction, the recovery
  rotation, the multi-owner ceremony and the break-glass root rotation.
- An identity whose key the app holds can found, rotate, interact, anchor
  credentials, recover, and move to a new phrase.
- The core holds no key it could use to rotate an identity whose key the app
  holds; its post-quantum commitment and messaging keys are the app's.
- An Identity Agent on a rented machine can be driven by an app that holds the key with no
  owner route needed to learn which key to sign with, and cannot pin the
  identity by withholding a signed event.
- Phrase-only recovery needs one public locator.
- The next keys are protected against a quantum attacker from founding. The key
  in force, and the rotation that reveals it, wait for the CESR code assignment;
  the switch is one setting.
- Events grow once stage two reveals ML-DSA-65 keys and signatures (about 2.6 KB
  and 4.4 KB as text), as ADR-022 accepts.
- The app keeps a record of what it reserved and signed and depends on it.
  Losing it (a wiped device) loses nothing the witnesses do not also hold.
- Some of this is decided here and built in stages. The multi-owner ceremony
  through a prepare and a commit, each owner's app signing as section 5 says,
  and a recovery rotation an app offers to undo interactions a thief anchored,
  both need the apps to hold each owner's keys; until the ceremony is built, one
  whose thresholds need more than the keys this Identity Agent holds is refused
  rather than added unsigned. The break-glass root rotation is built and signed
  and stays switched off until the people an identity deals with are told of a
  rotation, and until the app checks its three events as section 5 says.

## Alternatives considered

- **Keep appending first and signing after, and repair stranded events.** The
  event exists, and may be witnessed, before anybody has authorised it.
- **Have the app build events itself**, as KERI's client and agent split does.
  It would mean CESR serialisation and digests written in Dart. The core
  building and the app parsing with the same engine gives the same assurance.
- **Require both commitments now (`nt = "2"`).** No identity could rotate until
  the post-quantum code exists.
- **Publish the post-quantum key now under the proposed code.** It would
  protect the key in force today, and a key log can never be changed: if the
  code is assigned differently, every log that revealed it is unreadable by
  other implementations for good.
- **Keep the core's post-quantum key and prove the core holds the phrase's
  seed.** It leaves a key the app cannot recompute in its identity.
- **Each of the other key-math options** in section 7.

## What this does not decide

- **What a credential anchor must say.** The content checks before anchoring a
  credential stay those of ADR-045; the anchoring interaction uses these
  routes.
- **The device that signs through its own core.** ADR-044's signing queue is
  unchanged.
- **Making the identifier recoverable from the phrase alone**, for example by a
  phrase-derived locator held by witnesses. That changes the witness protocol,
  and can be added later for existing identities as well as new ones.

## Amendment 1 (2026-11-29): a recovery phrase is 12 words, or 24

A recovery phrase is 12 words (BIP-39, 128 bits of entropy) or 24 words (256
bits). Both are valid for ever, and a client chooses which it issues. The core
accepts exactly those two lengths and refuses any other, including the 15, 18
and 21 words that BIP-39 also defines. Everything
in this ADR derives from the 64-byte BIP-39 seed of the phrase, so the strength
of every key here is at most that of the phrase.

**Which length suits whom.** How the phrase is kept decides it. A person who
writes the words on paper copies twelve down accurately more often than
twenty-four, and a phrase copied wrong is an identity lost: a shorter phrase
written correctly protects more than a longer one that is not. A person who
keeps the phrase on a device that copies it exactly, such as an NFC tag, has
no copying to get wrong and gains the full margin of 24 words. The client
library issues 12 unless it is asked for 24.

**What the phrase protects.** The seed is PBKDF2-HMAC-SHA512 with 2048 rounds
over the phrase. Every key is derived from it by the paths in section 1: the
classical signing keys, the messaging keys, the per-relationship keys, the
post-quantum next keys (ML-DSA-65), and the keys that seal and unlock backups
and the vault. Because the post-quantum next keys come from the phrase too, a
commitment to one is no stronger than the phrase, whatever the strength of the
signature scheme. Against a classical search the phrase gives 128 bits (256 at
24 words). The published figure for a quantum search is about 2^64 Grover steps
at 128 bits, each step being one PBKDF2-HMAC-SHA512 of 2048 rounds. An
identity that relies on its post-quantum keys should therefore be kept under a
24-word phrase. Moving an identity to a new phrase is section 10.

**What is checked where.** The core checks the count of words wherever it
takes a phrase, and nothing else about it: a phrase with a wrong word or a
wrong checksum is not refused, it derives a different seed and opens nothing.
The client library offers a check of the word list and the BIP-39 checksum
(`Bip39.validateMnemonic`). Nothing in this repository calls it yet, so a
client that takes a phrase from a person should.

## Amendment 2 (2026-11-30): a recovery where the Identity Agent holds the key

Section 10 describes a recovery that an app carries out, holding the phrase. An Identity Agent that holds its identity's key itself is recovered from a backup archive (ADR-029). This is always so for one with owners, whose key derives from the machine's own seed carried in the archive. Such an agent carries out section 10's steps itself. Two things differ. The archive, not a bare locator, gives the log the witnesses are read against. And the key-in-force matching of step 2 is a check: every establishment event taken after the archive must name the key the restored seed derives at its generation.

1. Before anything is written, it reads the identity's log from the witnesses the archive's log names, and verifies each copy: every event validly signed and chained. Of the n witnesses named, with threshold t, n − t + 1 must answer holding the log, so that at least one witness that receipted the newest event answers. A witness counts only where it confirms its newest event by signing it over a fresh nonce, and only up to that event (section 9). What it does not confirm of a copy is still judged beside the others: it can show that there is more, and never that there is not. A witness that holds nothing does not count, unless the log is only an inception that no witness may yet have taken: enough witnesses must then answer over the nonce with nothing, and none may state that it holds the log. With fewer, it waits. It refuses for good where too few of the witnesses can be found ever to answer.
2. It combines the copies as section 9 does. It takes the longest chain of establishment events that enough witnesses hold, counting each against the witnesses in force and the threshold after the last one taken, then the longest run of interactions after it. An establishment event that too few witnesses hold makes it wait. Duplicity stops the recovery, and the person is shown both events. Duplicity is two different establishment events, or two different interactions, at one place, or an establishment event whose key the seed does not derive.
3. It restores the archive and installs the history it took as the identity's log. The archive supplies the data and the seed; the witnesses supply the key history. The key generation is set to the witnessed tip's. The person is told how many events came from the witnesses, and of which kinds.
4. It makes the recovery rotation itself from that tip. It reveals the key the tip committed to and commits to the next pair, as section 6 says. The rotation is signed, added only signed, and sent to the witnesses. The recovery is done once they hold it with receipts to its threshold.

The rotation moves the identity on from the restored keys. It does not stop the old instance from signing. Anything the old instance signs afterwards is a second history, which witnesses and watchers see as duplicity. It does not shut out anybody who holds the same seed: rotating protects against losing one key, not the seed (section 10).

## Amendment 3 (2026-12-01): the phrase's seed takes the place of one the core made first

Section 1 has every key come from the phrase. A core started with a relay named has made a root seed of its own before the front end that holds the phrase can hand it the phrase's. The core now takes the phrase's seed in its place while nothing depends on the one it made, and refuses it otherwise. The front end treats any answer but a success as a stop, and does not found. ADR-029 Amendment 9 states the conditions and the limits.

Section 5 still holds as written: a core that holds a different seed, or none, cannot add a key of its own to an event, and no proof that the core holds the phrase's seed is needed to sign one. That is also why a founding succeeded on a core that had kept its own seed. What needs the core to hold the phrase's seed is everything the core derives by itself: the per-relationship keys, the sign-in keys, the credential vault's key, and the key that locks its backups.

An identity founded before this, on a core that kept its own seed, has signing keys from the phrase and messaging keys the front end derived from the phrase and handed over (section 8). The keys its core derived by itself are from the core's own seed, and nothing yet moves them onto the phrase. *A fix is known and not built* (ADR-029 Amendment 9, the first limit).

## Amendment 4 (2026-12-01): the core records an identity only where its seed makes the key

ADR-029 Amendment 10 states the rule, the three kinds of device, the three acts by which a root seed reaches one, and every limit. It supersedes what Amendment 3 above says of a seed taking another's place: a person's device makes no seed, so there is none to replace. This amendment says what changes in this document.

**Section 1.** Every key comes from the phrase because the core checks it. On a person's device the root seed the core stores is the seed the phrase produces, and an identity is recorded only where that seed derives the key the identity's newest establishment event names.

**Section 3.** A founding committed through prepare and commit is refused with `seed_does_not_make_this_key`, and nothing is kept, where the stored seed does not derive the key the founding names and the key it commits to. So the front end hands the seed over before it founds, and stops on any answer but a success. On a person's device a rotation is refused the same way unless the stored seed derives the key it reveals and the key it commits to.

**Amendment 1 is superseded in what it says of a phrase's length.** It made a recovery phrase 12 words for a new identity and kept 24 valid. A recovery phrase is now 24 words (BIP39, 256 bits) and nothing else, wherever one is made, held, handed over or read:

- The client library's generator makes 24 words and refuses to make any other length.
- The core holds only 24 words as a person's recovery phrase, derives a seed, a backup key or a recovery from 24 words only, and refuses a founding on a person's device whose core holds words that are not such a phrase.
- Every one of these refusals is `not_a_recovery_phrase`, the code for a word the list does not hold or a checksum that does not match, and its detail says a recovery phrase is 24 words. Twelve words whose checksum matches are refused like any other count.

Amendment 1's reasoning about how strong a phrase is, and that no key is stronger than the phrase, stands. Its 128-bit figures describe a length that is no longer made or read.

**An identity founded on 12 words between 2026-11-30 and this amendment is founded again on 24.** *Accepted by design.* Nothing moves it: the move to a new phrase is not offered (section 10 as amended below), and its 12 words open no backup and begin no recovery. Its device is not called backed up or verified, and writes no backup: the core cannot tell from a seed whether 12 or 24 words made it, so a seed an earlier version was handed is backed up only once the 24 words that make it are held there (ADR-029 Amendment 10, decision 7). The client library says 12 such words are an earlier version's, not mistyped. No identity is known to have been founded on 12 words outside of testing.

**This changes a published contract.** `backup/identity-key-vectors.json` held four phrases, two of 12 words and two of 24. The two 12-word entries are removed, because an implementation that follows this contract derives nothing from them. The two 24-word entries are unchanged, byte for byte, so an implementation that checked against them needs no change.

**Section 5** still holds as written. A core that holds a different seed, or none, cannot add a key of its own to an event. It now also records no identity.

**Section 10, recovery, step 3.** The front end hands the phrase's seed to its new core before it installs the log. `POST /api/identity/restore` verifies the whole chain as before, and then records the identity only where the stored seed makes the key the log puts in force.

**Section 10, the move to a new phrase,** is not offered. The two rotations it describes finish without changing the seed the core stores, so afterwards the key in force would come from words that seed does not match, and the device could write no backup and could not be recovered. The client library answers "not offered", and a person's device refuses the first rotation. *A fix is known and not built:* the move redesigned so that the stored seed is replaced with it and every relationship is re-keyed. A move kept by an earlier version is settled before anything is signed: where its first step is not in the log it is dropped and the identity signs with the phrase in force; where it is, the new phrase controls the identity, the client library says so, and this device signs nothing more for it. What then recovers the identity depends on how far the move reached:

- *Both steps are in the log.* The new phrase's seed makes the key in force, so a new device given the new phrase recovers the identity from the log its witnesses hold (step 3 above). No backup this device wrote opens with the new phrase: each is locked under the old phrase's seed, which this device's core still stores, and once the second step is in its log the core no longer derives the key in force and writes no backup (ADR-029 Amendment 10, decision 7). *Accepted by design:* the move chose the new phrase over the old one, and the log is recovered from the witnesses.
- *Only the first step is in the log.* The old phrase's key is in force and commits to the new phrase's, which ADR-029 Amendment 10, decision 3, accepts for neither seed, so this version recovers the identity from neither phrase, by the witnesses or by a backup. The core still derives the key in force, so it can go on writing backups under the old phrase's seed that no restore records the identity from. *A fix is known and not built:* a recovery with the new phrase makes the second step itself, as section 10 describes, and a backup status proves the stored log with the stored seed as a restore does.

**Amendment 3's last paragraph.** An identity whose stored seed does not make its key is not moved onto the phrase. *Accepted by design:* it is founded again (ADR-029 Amendment 10, the first limit).

## Amendment 5 (2026-12-05): no relationship is made at an index any more

The pools of the earlier tree (contacts, sign-in, machines, the invocation log, messaging keys,
witnessing and both relay enrolments) hand out no index any more: every key that came from them is
made by the key derivation contract (ADR-089 Amendment 1). Their ranges are kept only so no index
in them is handed out again. A contact, URL relay enrolment, witnessing key, log signer or owner
identity made there is not read: state from before that amendment is not supported (its decisions
13 and 14). A device's own identity keeps the keys section 1 gives it.

## Amendment 6 (2026-12-07): an organisation's owners change its keys in one rotation

ADR-087 Amendment 6 states the rules an organisation's keys obey: its machine's key signs daily
work and carries all the signing weight; its owners, to their threshold T, make every rotation;
the machine commits to no next key. This amendment says what that changes in the ceremony, in
section 3's check by several signers, and in section 6's layout.

**One rotation.** A ceremony makes one rotation. A hand-over is that one rotation, listing no
machine key. Section 6's second rotation, the owners' after-next keys and the identity's own share
in `n` (`own_next_digests`) are gone: the machine has no next key, so the terms name none.

**Who holds an invite.** Every owner who takes part holds one, the owners the log names included.
An owner the log names is invited at its place among the owners, with the pair the newest
establishment event lists for it, and accepts only as that owner identity, revealing the key whose
digest is the first of that pair. A person brought in accepts with its first owner key. Each sends
the digests of the next generation of its classical and post-quantum owner keys (ADR-030
Amendment 5). The terms carry, for each person brought in, the redeem text they signed, that
signature and their identity's key log (`binding`), so every other owner's device checks that the
key and pair listed for them are the ones their identity signed for (ADR-087 Amendment 6, rule 6).

**When the rotation is made.** Once every person brought in has accepted, and the owners named now
who accepted meet the next threshold of the event before. Every owner who accepted signs. The
machine signs last, with the key the rotation lists first, so nothing is in the log until every
owner who agreed has signed. In a hand-over the owners' signatures alone make the event.

**An owner who takes no part is carried forward:** its key in force is listed again at weight
`"0"` and its pair is committed again unchanged (ADR-087 Amendment 6, "A ceremony is one
rotation, and an owner who takes no part is carried"). It does not sign.

**Removing an owner.** The ceremony is started with `remove`, the owners to leave out. The owners
who stay must meet the threshold in force by themselves; where they cannot, the ceremony is
refused and says to lower the threshold first. A ceremony that only removes may invite nobody.
`threshold` is from 1 to the number of owners after the rotation, and the machine is never
counted.

**The layout, in place of section 6's for an organisation.**

- `k` is the machine's key, where the rotation lists one, then one key per owner: the owners the
  log names, in the log's order and without those removed, then those brought in, ordered by their
  owner identity's identifier as ASCII strings, ascending. So an owner keeps its place from one
  rotation to the next.
- `n` is each owner's pair, classical then post-quantum, in the same order, and nothing else.
- `kt` and `nt` are as ADR-087 Amendment 6, rule 4, gives them.
- An owner the log names at place *j* signs at index *j* (*j* + 1 where a machine key leads), with
  ondex 2*j*, the place of its classical digest in the event before's `n`. An owner brought in
  signs current-only at its index. The machine signs at index 0, current-only.

Section 6's thresholds table keeps its `nt` column for stage one (two owners who must both act:
`[["1", "1"], ["1", "1"]]`; three owners, any two: `[{"1/2": ["1", "1"]}, …]`). Its `kt` column
does not apply to an organisation: with a machine key listed, `kt` gives the machine `"1"` and each
owner `"0"`, and in a hand-over it is the owners' as rule 4 gives it.

**Section 3's check by several signers.** A signer no longer sorts the owner list. It computes the
layout above from the organisation's verified log and the terms, and checks `k` and `n` whole by
ADR-087 Amendment 6's rule 6. It signs a rotation at the place after the log's last event or,
where interactions follow the newest establishment event, at the place after that event, which
supersedes them as KERI's recovery rotation does; never below an establishment event. "A
hand-over's second rotation is placed by the first" no longer applies.

**The routine change of the machine's key, and a replacement,** are this same ceremony: started on
the machine with `new_machine_key`, or by a waiting machine that replaces a lost one (ADR-087
Amendment 6). The machine's own rotation routes do not rotate an organisation whose owners name its
keys (409 `owners_name_the_machines_key`).

**Section 10 and Amendment 2,** where an Identity Agent holds the key and makes the recovery
rotation itself: for an organisation, that rotation lists the machine's new key, then each owner's
key, and needs its owners' signatures (ADR-029 Amendment 12).
