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
- **The offered key**, as the device received it from the machine before it
  was asked to anchor (and, on sealed hardware, as the attestation it checked
  covers it). The machine offers no next key: the founding's next keys are the
  owner's.
- **The owner key**: the key the owner's device made for this founding and
  sent with its request. It is listed in the founding beside the offered key
  and carries no signing weight there; it is what lets the owner, and only the
  owner, change the identity's keys later.
  Each key is the CESR text of an Ed25519 key, code `D`, and is compared as
  text. The vectors give them in this form only. An implementation may take a
  key from its caller in another spelling (the Go reading also takes plain
  base64 of the 32 bytes), and puts it into this one before comparing.
- **The owner's next pair**: the Blake3-256 digest (CESR code `E`, 44
  characters) of the owner's classical next key, then that of its post-quantum
  next key, as the owner's device sent them. Only digests are sent, so the
  next keys themselves stay unrevealed until they are used. A caller whose
  owner key is the offered key, whose two digests are one digest, or that holds
  a value of any other form has made a mistake, and nothing is checked.
- **X.**
- **The device's witness rule**: `accepted`, the non-transferable identifiers
  of the witnesses it accepts; `none_allowed`, whether it accepts a founding
  that names no witnesses; and `least_threshold`, the fewest receipts it accepts
  as the founding's witness threshold when it names witnesses (below one is read
  as one). Absent, `none_allowed` is false and `least_threshold` is one: the
  strict reading. Which witnesses are acceptable is the device's own
  decision, made before and independently of what the machine proposes: a
  witness is never accepted because the prepared founding names it.

A founding with no witnesses can be anchored and never confirmed (ADR-087,
decision 4). A device accepts one only by saying so in its rule, and says so to
the person when it anchors one.

The check fetches nothing and reads no log.

## The steps

The first that fails is the answer. Each refusal has one code.

1. **It is one event, written the one way.** A message longer than 65,536
   bytes is not read: `not_an_event`. An honest founding is about 560 bytes,
   and a few hundred more for each witness, so the bound leaves room for any
   founding a device would accept while keeping a hostile machine from making
   the owner's device, often a phone, spend its memory. The event is the
   message up to the brace that closes its first JSON object (strings read as
   JSON reads them). Then, in this order:
   - it is valid JSON, otherwise `not_an_event`. This comes first, so text
     whose braces balance and that is not JSON is never read further;
   - it nests no deeper than 8, counting objects and lists outside strings,
     otherwise `not_an_event`. A founding nests three deep: the event, its
     seals, the owner seal;
   - it begins `{"v":"`, otherwise `not_an_event`;
   - the version string, the text from there to the next `"`, matches exactly
     `^KERI10JSON[0-9a-f]{6}_$`, otherwise `other_terms`: another version, or
     a version string with anything after its size, is another reading;
   - the size it states, in hexadecimal, is the event's length in bytes,
     otherwise `not_an_event`;
   - the event holds no backslash, no space and no byte outside printable
     ASCII (`0x21` to `0x7e`), anywhere, otherwise `not_canonical`. An
     inception's values are all CESR text and hexadecimal counts, which hold
     none of these, so this is the event written again compactly, which is
     how some KERI readers check an event. An event written any other way is
     accepted by some readers and refused by others, so its M is refused;
   - it is a JSON object whose fields are each written once, otherwise
     `not_an_event`;
   - `t` is written `"icp"` or `"dip"`, otherwise `not_an_inception`: only
     an inception states thresholds to compare;
   - `kt` is written exactly `["1","0"]` and `nt` exactly `["1","1"]`,
     otherwise `other_terms`. The offered key alone meets the signing
     threshold and the owner key carries no signing weight; either key of the
     owner's next pair meets the next threshold. Anything else written there,
     whether it means something else (`"1"`, under which the owner key could
     sign alone; `["1","1"]`; `["1/2","1/2"]`; `"0"`), means the same written
     another way (`nt` written `"1"`, or its one clause inside a further
     list), or is no threshold at all (`[]`, `["x"]`), is a term a founding
     does not state, and gets the one code whether or not it reads as a
     threshold;
   - `t` is a string, and `s` and `bt`, where present, are counts in their
     one spelling (lowercase hexadecimal, no leading zero). Otherwise
     `not_an_event`.
2. **It names no delegator**: `t` is not `dip` or `drt` and there is no `di`
   field. Otherwise `delegated`. An owned machine founds its own
   identity; it never takes one delegated from its owner.
3. **It is an inception**: `t` is `icp`. Otherwise `not_an_inception`.
4. **It is the first event of its log**: `s` is `"0"` and there is no `p`
   field. Otherwise `not_first`.
5. **Its digest gives M.** The Blake3-256 digest of the event's bytes, with the
   values of `d` and `i` each replaced by 44 `#` characters, is `d`, and `i` is
   `d`. Otherwise `not_its_digest`. M is that value.
6. **It lists the offered key, then the owner key.** `k` is a list of strings
   (otherwise `not_an_event`) and is exactly two keys: the offered key, then
   the owner key (otherwise `wrong_key`). Any other key, or these two in the
   other order, would be a party that could sign as M or a key the owner does
   not hold.
7. **It commits to exactly the owner's next pair.** `n` is a list of strings
   (otherwise `not_an_event`) and is exactly two digests: the owner's
   classical next digest, then its post-quantum one, the order in which an
   identity founded on a device commits to them (ADR-061, section 6).
   Anything else is `wrong_next_key`: another digest in either place, the two
   in the other order, either repeated, one alone, or a third entry. Only
   the keys these digests commit to can change M's keys, so a commitment to
   any other key, the machine's included, would let a party other than the
   owner change them.
8. **It states no configuration trait**: `c` is an empty list. Otherwise
   `other_terms`. A trait (`EO`, `DND`, and the others) changes what the
   identity may do later.
9. **Its owner set is exactly X, and the owner seal is its only seal.** The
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
10. **Its witnesses are accepted.** `b` is a list of strings (otherwise
    `not_an_event`). Each is in `accepted` and none is named twice; and when `b`
    is empty, `none_allowed` is true. Otherwise `witness_not_accepted`.
11. **Its witness threshold is accepted.** `bt` is present (otherwise
    `not_an_event`). With no witnesses it is 0. With witnesses it is at most
    their number and at least `least_threshold`, and so never 0. Otherwise
    `threshold_not_accepted`.
12. **It is an event the engine accepts as written**: exactly the fields an
    `icp` defines, `v t d i s kt k nt n bt b c a`, in that order; a version
    string that states its true size; `k` holding Ed25519 keys (code `D`) and
    `b` non-transferable identifiers (code `B`). Otherwise `not_an_event`.
    After this no field is unread: an `icp` has no other.
13. **It is signed by the offered key over exactly these bytes.** What follows
    the event is exactly `-AAB` (one indexed controller signature) followed by
    one Ed25519 indexed signature at place 0 (code `A`, index character `A`,
    then 86 characters), and nothing else: no second signature, no second
    group, no group of another kind around it. That signature verifies under
    the offered key over the event's bytes. Otherwise `not_signed`.

A founding that passes gives **M**, its witnesses (`b`, in order) and its
threshold (`bt`). The device anchors M and nothing else.

## The refusal codes

Add to them; never rename one.

| Code | Means |
|---|---|
| `not_an_event` | not one event the engine accepts as written, or a size the version string misstates |
| `not_canonical` | not written compactly in printable ASCII without escapes |
| `delegated` | a delegated inception, or any event naming a delegator |
| `not_an_inception` | an event of another type |
| `not_first` | a sequence number other than 0, or a prior event named |
| `not_its_digest` | the identifier is not the digest of these bytes |
| `other_terms` | a version string other than exactly version 1 JSON, thresholds other than exactly as stated, or a configuration trait |
| `wrong_key` | keys other than exactly the offered key, then the owner key |
| `wrong_next_key` | commitments other than exactly the owner's next pair, in order |
| `owner_not_exactly` | an owner set other than exactly X |
| `another_seal` | anything in `a` besides the one owner seal |
| `witness_not_accepted` | a witness outside the accepted set or named twice, or none where none is not allowed |
| `threshold_not_accepted` | a witness threshold outside the device's bounds |
| `not_signed` | anything after the event but the one signature, at place 0, by the offered key over these bytes. The event carries the machine's signature alone: a second signature after it, the owner key's included, is refused too. The owner key signs the request to prepare, not the event |

## The vector file

`seeds` are 32-byte Ed25519 seeds (RFC 8032) in lowercase hex, by a label;
every key that is offered, listed or signs an event comes from one, and each
case's `owner_next_digest` is the digest of a key from one. `witnesses` gives
each witness's seed and the non-transferable identifier it makes. Each case has
`prepared` (the event's JSON followed by its attached signatures, as text),
`expected` (`key`, `owner_key`, `owner_next_digest`,
`owner_next_post_quantum_digest`, `owner`, and `witnesses`: `accepted`,
`none_allowed`, `least_threshold`) and `expect`: `refusal` for a refused
founding, or `machine`, `witnesses` and `threshold` for one that passes. A
refused case differs from the founding an honest machine prepares in the one
thing it tests, and is digested and signed again after the change, so it fails
for that one thing.
