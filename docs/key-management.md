# Key Management: One Root of Trust

This document states the Identity Agent's key-management model in one place,
as the code stands today. It applies identically to desktop and mobile: the
same client code makes keys, and the same core derives them.

## The recovery phrase is the root of a person's identity

The BIP39 recovery phrase made at onboarding, and shown to the person to write
down, is the only secret a person must safeguard. It is 24 words (BIP39, 256
bits of entropy) everywhere: where one is made, held, handed over and read.
No other length is a recovery phrase, twelve words whose checksum matches
included, and a phrase is
checked against BIP39's word list and its checksum before anything is derived
from it, in the client and in the core. Words that fail are answered
`not_a_recovery_phrase`: a mistyped phrase is told apart from a phrase that is
valid and wrong.

```
recovery phrase (the person's)
  └─ BIP39 seed (64 bytes, PBKDF2-HMAC-SHA512)   = the device's root seed
      ├─ SLIP-0010 m/44'/0'/1'/purpose'/n1'…n8'/algorithm'/generation'
      │    the key derivation contract (ADR-089,
      │    identity-agent-core/contracts/key-derivation/key-derivation.md)
      │   ├─ a contact and every other one-relationship identifier, from
      │   │    32 random bytes (purpose 1)
      │   ├─ sign-ins and every relationship with a named party (purpose 2)
      │   ├─ an asset's keys, from its random id (purpose 3)
      │   ├─ a URL relay enrolment, from the relay's address (purpose 4)
      │   ├─ the witnessing key and the log signer, from 32 random bytes
      │   │    never carried in a backup (purposes 5 and 6)
      │   ├─ an owner's keys for an organisation (purpose 7)
      │   └─ an owner identity for a machine, from 32 random bytes, and the
      │        key its backups are sealed to (purpose 8)
      ├─ SLIP-0010 m/44'/0'/0'/index'/generation'   the earlier tree
      │   ├─ the identity's own signing keys (index 0), post-quantum next keys
      │   │    (7000001) and messaging keysets (7000002)
      │   └─ sign-in relationships made before sign-ins moved to the contract,
      │        read as they were; nothing else made here before is read
      └─ the credential vault's encryption key (HKDF from the same root)
```

**Random bytes are used once.** Every draw a key is made from is recorded,
by its SHA-256, before the key exists, and a repeat is drawn again or refused
(ADR-089 Amendment 1). The row that keeps the bytes is written before anything
made from the key leaves the device, so a key made from random bytes is never
one the device cannot make again from its backup.

**On a person's device, the root seed the core stores is the seed the
person's words make, or the device has no identity.** The front end derives
the identity's signing keys from the phrase, and the core derives every other
key from the root seed it stores. Those are one root only if the stored seed
is the phrase's seed. The core makes that so in two ways: nothing on a
person's device makes a root seed, and an identity is recorded only where the
stored seed derives the key the identity names.

## What kind of device a core runs on

The core is the same code on a phone, on a machine its owner rents, and
beside a front end that reaches an Identity Agent kept elsewhere. Where a
root seed may come from differs between them, and the core cannot tell which
it is. So whoever starts it says, before it starts.

| Kind | How it is declared | Where its root seed comes from |
|---|---|---|
| A person's device | The phone entry point (`mobilecore.StartServer`) declares it itself. A desktop front end sets `IDENTITY_AGENT_DEVICE_KIND=persons-device` in the environment it starts the core with. | The seed the person's recovery words make. The core never makes one. |
| A machine that waits to be owned | `IDENTITY_AGENT_DEVICE_KIND=machine`, or `Config.DeviceKind` for a program built on the core. | 64 random bytes the machine makes the first time it starts. No words make it. |
| A front end only | `IDENTITY_AGENT_DEVICE_KIND=front-end`, or `mobilecore.StartServerAs("front-end", …)` on a phone. **It is also what a core is when nothing was declared and it holds nothing.** | It holds none, and founds nothing. It holds no recovery words either. |

A core that holds a root seed or an identity and was told no kind does not
serve. It exits saying the kind is missing (`device_kind_not_declared`).
Started as a front end it would silently be unable to sign, and guessing the
other way could make a seed where a person's belongs. A core declared a front
end that holds either does not serve (`device_kind_does_not_fit`).

The kind says which of the acts below are possible. It never makes one
happen: a production build still refuses a person's root seed on hardware
that cannot protect it.

## The three acts by which a root seed reaches a device

Nothing else makes or replaces a root seed. Everything else reads it, and
answers `no_root_seed` where there is none.

1. **A person's seed arrives**, on a person's device that holds none. The
   front end posts the 64-byte seed the words make to its local core
   (`POST /api/keystore/root-seed`), or a restore from the recovery words
   stores it. The route answers the owner only, is refused on a machine that
   answers to somebody else, and is refused on any device that is not a
   person's (`not_on_this_kind_of_device`). The same seed again changes
   nothing. A different seed already stored is refused
   (`a_different_root_seed_is_established`): a person's seed is never
   replaced.
2. **A machine that waits to be owned starts for the first time** and makes
   its own seed. It then enrols at its URL relay, if one is named, and can be
   offered to an owner.
3. **A restore replaces that machine's own seed** with the seed of the
   identity being restored, while the machine holds no identity. In the same
   act the machine sets aside everything its old seed made. Its old relay
   address is given back to the relay only once the restore is live, and a
   restore that is put back takes everything up again.

The front end hands the seed over before it founds. Any answer but a success
is a stop: the client library throws `RootSeedNotEstablished` or
`RootSeedRefused`, with the core's reason, and a front end does not found
after one. On a person's device the core's relay starts once the identity is
recorded, not before.

## An identity is recorded only where the seed makes its key

The store has one way to write a first identity record, and it takes a proof
that only one function makes (`foundingproof.Check`): the stored root seed
derives the key the identity's newest establishment event names, and that
event commits to the key the seed derives next. Every route an identity
arrives by goes through it: a founding the front end signs, a founding the
core signs, a machine founded by an exchange, a restore from a backup
(including the row a restored database carries), and a log installed from the
witnesses. A refusal carries the code `seed_does_not_make_this_key`, and
nothing is saved.

On a machine that waits to be owned one more case is accepted: the identity's
key log shows the seed made every key from the founding up to a rotation,
signed by the seed's next key, that handed the keys to the owners' devices.

On a machine, an organisation's shape is accepted too: the seed makes the key
the newest establishment event lists first, that event gives it the signing
weight `"1"` and every owner's key `"0"`, and it commits to none of the seed's
keys, only to the owners' next pairs (ADR-029 Amendment 12, decision 7). This
is how a machine founded by the exchange, restored, or taking a lost machine's
place is recorded.

## An organisation's keys

An organisation's machine signs its daily work, and its owners, to their
threshold, make every rotation (ADR-087 Amendment 6). Each establishment event
lists the machine's key, then one owner key per owner (purpose 7, made on each
owner's own device for the owner identity the log names), and commits only to
the owners' next pairs. So:

- **A routine change of the machine's key** is an owners' ceremony started with
  `new_machine_key`. The machine lists the key it makes at its next generation
  and signs the rotation last with it.
- **A machine lost with no backup** is replaced through the owners: a machine
  that waits to be owned offers its key, an owner asks it
  (`POST /api/organisations/{aid}/replace-machine`), and the owners' rotation
  lists that key. What the lost machine's seed made is not recovered.
- **Every new machine key an owner's device signs comes with the machine's
  attestation of it,** which proves sealed hardware running accepted code, not
  which machine.
- **A machine stops signing as the organisation** once the witnessed log's
  newest establishment event lists no key its seed makes, and signs again once
  one does.

On a person's device every later establishment event is held to the seed
too, by the same code: it is added to the identity's key log only if the
stored seed derives every key it names and the key it commits to. That is
checked where events are saved, so it holds for every route an event can come
by (an event the front end commits, a rotation the core builds, a recovery's
rotation, an event stored as given, a log taken from the witnesses). The
identity record then moves only to a key its own stored log names. A restore
onto a device that already holds the identity takes neither its record nor
its key log from the archive.

**Moving an identity to a new recovery phrase is not offered.** The move as
designed (ADR-061 section 10) finishes without changing the seed the core
stores, so afterwards the key in force would come from words that seed does
not match. The client library answers "not offered", and the core refuses the
rotation that would begin it.

## Where the recovery words are today

This is what the code does now. It is stated plainly because part of it is a
limit that has a known fix, not yet built.

- The front end makes the words and gives them to its core to hold
  (`PUT /api/keystore/recovery-phrase`), wrapped under the device's hardware
  key like the root seed. The hold is for the time until the person confirms
  the words are written down, and it is deleted then.
- Only a person's device takes the words, or the messaging seed they make
  (`POST /api/keystore/messaging-seed`). A front end only and a machine refuse
  both (`not_on_this_kind_of_device`), and neither tries the words on an
  archive or seals a backup with them.
- While the words are held, the front end reads them back from the core for
  each signature it makes with the identity's key
  (`POST /api/keystore/recovery-phrase/open`).
- A recovery from a backup sends the words to the core three times: to check
  the archive, to start the recovery, and to finish it. On a person's device a
  backup export can take them too.
- The handover gives the core the 64-byte seed the words make, never the
  words.
- While the core holds the words, it refuses a seed they do not make
  (`the_words_held_do_not_make_this_seed`), and on a person's device that
  holds a seed it refuses to hold words that do not make it. A front end that
  showed one phrase and handed over the seed of another is caught at
  founding.
- A backup never carries the words a device holds, and a restore writes none.
- No route returns the root seed.

*A fix is known and not built:* recovery and export take the 64-byte seed
and never the words, and the hold is removed.

## Recovery

- **From the words and a backup, on a person's device.** The device holds no
  seed. The core opens the archive, checks it, stores the words' seed (act
  1), restores through the proof above, makes the recovery rotation, and
  starts its relay once the restore is live. A restore that is abandoned
  removes the seed again, so the device is as it began. A device that already
  holds a different seed is refused.
- **From the words and the identity's witnesses alone** (ADR-061 section 10).
  The front end hands the seed over first, then installs the witnessed log
  (`POST /api/identity/restore`), which passes the same proof.
- **An Identity Agent with owners, onto a machine.** The archive carries the
  machine's own seed, which takes the place of the seed the new machine made
  (act 3). It is restored only onto a machine that waits to be owned and
  holds no identity, and only by its owners' approval from their own devices
  (ADR-029 Amendment 12, decision 3): a machine refuses a restore by anybody's recovery
  words before it opens anything (409, `the_owners_approve_this_restore`), so
  no owner's key is ever made on it. For an organisation, the recovery
  rotation names the new machine key and is signed by the owner's device
  after it approves the restore, by an owner who meets the owners' threshold
  alone.

A backup archive restores state (contacts, the key log, credentials,
settings). For a person's identity the words alone are enough for the key
material. Words restore only their own person's identity: a person's device
refuses, with the same code, an archive that carries a machine's own seed or
whose key log names owners.

## What a backup status may say

- **A person's device** counts a backup as verified when the archive just
  written reopens and matches, and the stored seed makes the identity's key.
  A fresh device with the words then opens it.
- **An Identity Agent with owners** cannot open its own backups, so it never
  says it did. Its status is "written, not yet opened by an owner" until an
  owner's device has opened one, and "verified by an owner" with the date
  from then.
- **An Identity Agent with no owner to seal to, which is not a person's
  device whose seed makes its key, writes no backup.** Nothing but that
  device could open one. Export answers `nothing_else_could_open_it`, and the
  status says "not backed up" with that reason. A person's device whose
  stored seed does not make its identity's key is in this state: its
  identity is founded again.
- **A person's device whose seed an earlier version was handed writes no
  backup until the 24 words that make its seed are held there once.** That
  version made 12-word phrases, and the seed does not show which made it.
  Export answers `words_from_an_earlier_version`, and the status says "not
  backed up" with that reason.

## What KERI does and does not govern

KERI governs *events*: inception, rotation, the key log, signatures, and
their verification. It does not prescribe how an implementation generates,
derives or stores private keys. That is key management, and this document is
its specification for this codebase. Deriving per-relationship identifiers
from one root (BIP32/SLIP-0010) is an implementation choice that keeps many
pairwise keys recoverable from a single secret. Each derived identifier is
still an ordinary KERI identifier with its own key log.

## At-rest protection (defence in depth, never part of recovery)

The core's root seed is stored in `secureenclave/root_seed.key`, wrapped under
a platform hardware key where one is usable. Beside it the core records
whether the seed is a person's or the machine's own; that record chooses a
backup's mark and is never taken as proof of anything. Hardware wrapping is a
device-local confidentiality layer only: losing a person's device or its
secure element never loses anything the words and a backup cannot restore.

The limits of this model, each with its kind and its fix where one is known,
are in ADR-029 Amendment 10.
