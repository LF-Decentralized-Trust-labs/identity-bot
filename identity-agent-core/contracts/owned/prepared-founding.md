# A prepared founding is checked before it is anchored (ADR-087, decision 6)

How an owner's device decides whether it may anchor the inception a machine
prepared for it. This is the whole of the check, so another implementation can
be written from it. It covers step 2 of decision 6 of ADR-087, except its last
point (that the owner's log anchors nothing yet, or already seals these exact
bytes), which is a question about the owner's log and is answered by whatever
writes that log.

Worked examples, each with the refusal it must give or what a founding that
passes names: `../../ownership/prepared-founding-vectors.json`, checked
independently by `../check_prepared_founding_vectors.py`, which needs the
`blake3` module. The Go reading is `ownership.CheckPreparedFounding`.

Below, **M** is the identifier the founding gives the machine's Identity Agent,
and **X** the owner identity the device minted for this founding.

## Why it is checked whole

An anchor is never withdrawn, and the machine may be hostile. Once X seals M,
any machine that publishes the event M names is, truthfully, a machine X agreed
to own. So the device anchors only an event it has read in full and found to be
the founding it expects and nothing more.

M is the digest of every byte of the event, and the anchor names M. A byte the
check did not read cannot change after the check: changing it changes M, and
the anchor then names nothing. So the bytes checked are the bytes anchored, and
the check only has to leave no field unread.

## What the check is given

- **The prepared founding**: the message the machine returned, the inception's
  exact bytes followed by its attached controller signatures, as a key log
  carries it.
- **The offered key and the offered next key**, as the device received them
  from the machine before it was asked to anchor (and, on sealed hardware, as
  the attestation it checked covers them). Each is the CESR text of an Ed25519
  key, code `D`. An implementation that receives a key in another spelling puts
  it into this one first.
- **X.**
- **The device's witness rule**: `accepted`, the non-transferable identifiers
  of the witnesses it accepts; `none_allowed`, whether it accepts a founding
  that names no witnesses; and `least_threshold`, the fewest receipts it accepts
  as the founding's witness threshold when it names witnesses (below one is read
  as one). Absent, `none_allowed` is false and `least_threshold` is one: the
  strict reading.

A founding with no witnesses can be anchored and never confirmed (ADR-087,
decision 4). A device accepts one only by saying so in its rule, and says so to
the person when it anchors one.

The check fetches nothing and reads no log.

## The steps

The first that fails is the answer. Each refusal has one code.

1. **It is one event, readable.** The event is the bytes its version string
   says it has; it is a JSON object whose fields are each written once; `t` is
   a string; `s` and `bt`, where present, are counts in their one spelling
   (lowercase hexadecimal, no leading zero); `kt` and `nt` are thresholds.
   Otherwise `not_an_event`.
2. **It names no delegator**: `t` is not `dip` or `drt` and there is no `di`
   field. Otherwise `delegated`. A delegated identity is never owned.
3. **It is an inception**: `t` is `icp`. Otherwise `not_an_inception`.
4. **It is the first event of its log**: `s` is `"0"` and there is no `p`
   field. Otherwise `not_first`.
5. **Its digest gives M.** The Blake3-256 digest of the event's bytes, with the
   values of `d` and `i` each replaced by 44 `#` characters, is `d`, and `i` is
   `d`. Otherwise `not_its_digest`. M is that value.
6. **It is version 1 JSON**: the event begins `{"v":"KERI10JSON`. Otherwise
   `other_terms`. This is how a founding is written and how every other check
   of it reads.
7. **It is on the offered key alone.** `k` is a list of strings (otherwise
   `not_an_event`) and is exactly one key, the offered key (otherwise
   `wrong_key`). A second key would be a second party that could sign as M. The
   signing threshold `kt` is the string `"1"` (otherwise `other_terms`).
8. **It commits to the offered next key.** `n` is a list of strings (otherwise
   `not_an_event`) and is exactly one digest, the Blake3-256 digest of the
   offered next key's CESR text, written as CESR code `E` (otherwise
   `wrong_next_key`). The next threshold `nt` is the string `"1"` (otherwise
   `other_terms`): a next threshold of `"0"` abandons the identity, which could
   then never rotate.
9. **It states no configuration trait**: `c` is an empty list. Otherwise
   `other_terms`. A trait (`EO`, `DND`, and the others) changes what the
   identity may do later.
10. **Its owner set is exactly X, and the owner seal is its only seal.** The
    `a` list is read element by element as `owned.md` reads it ("Reading an
    `a` list"):
    - an element that is unreadable there, including an object with a key
      written twice or with an escape, is `another_seal`;
    - the owners the event names (`owned.md`, "The owner seal") are not exactly
      X: `owner_not_exactly`. This covers another owner, an additional one, and
      none;
    - the list is anything but the one owner seal `{"i": X, "s": "0", "d": X}`:
      `another_seal`. This covers an event seal of another event, a digest
      seal, and the owner seal written twice.
11. **Its witnesses are accepted.** `b` is a list of strings (otherwise
    `not_an_event`). Each is in `accepted` and none is named twice; and when `b`
    is empty, `none_allowed` is true. Otherwise `witness_not_accepted`.
12. **Its witness threshold is accepted.** `bt` is present (otherwise
    `not_an_event`). With no witnesses it is 0. With witnesses it is at most
    their number and at least `least_threshold`, and so never 0. Otherwise
    `threshold_not_accepted`.
13. **It is an event the engine accepts as written**: exactly the fields an
    `icp` defines, `v t d i s kt k nt n bt b c a`, in that order; a version
    string that states its true size; `k` holding Ed25519 keys (code `D`) and
    `b` non-transferable identifiers (code `B`). Otherwise `not_an_event`.
    After this no field is unread: an `icp` has no other.
14. **It is signed by the offered key over exactly these bytes.** Among the
    signatures attached after the event, one indexed at place 0 verifies under
    the offered key over the event's bytes. Otherwise `not_signed`.

A founding that passes gives **M**, its witnesses (`b`, in order) and its
threshold (`bt`). The device anchors M and nothing else.

## The refusal codes

Add to them; never rename one.

| Code | Means |
|---|---|
| `not_an_event` | not one event the engine accepts as written |
| `delegated` | a delegated inception, or any event naming a delegator |
| `not_an_inception` | an event of another type |
| `not_first` | a sequence number other than 0, or a prior event named |
| `not_its_digest` | the identifier is not the digest of these bytes |
| `other_terms` | another version or serialisation, a threshold other than one, or a configuration trait |
| `wrong_key` | keys other than exactly the offered key |
| `wrong_next_key` | a commitment other than exactly to the offered next key |
| `owner_not_exactly` | an owner set other than exactly X |
| `another_seal` | anything in `a` besides the one owner seal |
| `witness_not_accepted` | a witness outside the accepted set or named twice, or none where none is not allowed |
| `threshold_not_accepted` | a witness threshold outside the device's bounds |
| `not_signed` | no signature by the offered key over these bytes |

## The vector file

`seeds` are 32-byte Ed25519 seeds (RFC 8032) in lowercase hex, by a label;
every key that is offered or signs an event comes from one. `witnesses` gives
each witness's seed and the non-transferable identifier it makes. Each case has
`prepared` (the event's JSON followed by its attached signatures, as text),
`expected` (`key`, `next_key`, `owner`, and `witnesses`: `accepted`,
`none_allowed`, `least_threshold`) and `expect`: `refusal` for a refused
founding, or `machine`, `witnesses` and `threshold` for one that passes. A
refused case differs from the founding an honest machine prepares in the one
thing it tests, and is digested and signed again after the change, so it fails
for that one thing.
