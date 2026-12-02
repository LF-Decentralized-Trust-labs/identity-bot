# ADR-029: Backing Up Without the Recovery Phrase

**Status:** Accepted
**Date:** 2026-07-29
**Extends:** ADR-014 (Key Custody), ADR-027 (Hardware-Gated Signing Key Custody)
**Amended:** 2026-11-15 — a slot bound to the file it is in (see "Amendment, 2026-11-15: a slot bound to the file it is in" at the end)
**Amended:** 2026-11-15 — a key for each utility app, held in the core (see "Amendment, 2026-11-15: a key for each utility app, held in the core" at the end)
**Amended:** 2026-11-30 — where an identity has a founding salt, the signing key checked is the one its root seed derives through that salt (see ADR-087 Amendment 1)
**Amended:** 2026-11-30 — an owned machine sends a destination only what its owners can open, verified at creation (see "Amendment, 2026-11-30: an owned machine sends a destination only what its owners can open" at the end)
**Amended:** 2026-11-30 — Amendment 4: a restore onto a new machine finishes there: the Identity Agent follows the witnessed log and makes the recovery rotation of a key it holds, the owners' seal keys travel in the archive, the contacts check says what it proved, and the machine says what it must be given again (see "Amendment 4, 2026-11-30: a restore onto a new machine finishes there" at the end)
**Amended:** 2026-11-30 — Amendment 5: an owner seals each Identity Agent it owns to a key of that owner identity's own, found again from the recovery phrase alone (see "Amendment 5, 2026-11-30: a key for each owner identity" at the end)
**Amended:** 2026-11-30 — Amendment 6: an Identity Agent with owners is restored onto a new machine by an owner's approval from the owner's own device, which opens its slot and sends the content key only to a machine whose hardware vouches for the key it is sent to; the archive carries the identity's signature, where its key log stood, and a commitment to the content key; the same exchange, run as a check, restores and wipes (see "Amendment 6, 2026-11-30: an owner's device approves a restore onto a new machine" at the end)
**Amended:** 2026-12-01 — Amendment 7: the machine reads the identity's witnessed log after it decrypts the archive, from the archive's own log; the owner's device reads it from the inception it checked at founding; a check run unpacks only on a sealed volume and otherwise stays in memory; a development build says when firmware was not checked (see "Amendment 7, 2026-12-01: where the witnessed log is read from, and where a check keeps its scratch" at the end)
**Amended:** 2026-12-01 — Amendment 8: a restore by an owner's approval goes live: what the machine does after its checks, what it does not answer until then, what the owner's device believes, and the limits of the whole exchange, each with its kind (see "Amendment 8, 2026-12-01: a restore by approval goes live, and its limits" at the end)

## Context

Every backup key slot derived its wrapping key from something the owner holds — the recovery phrase, a passphrase, a guardian group. That means the machine writing the archive had to be given one of those secrets. The client loaded the phrase and posted it with every export.

When that machine is one somebody else operates — an instance on a rented machine, a shared server, any hardware whose owner is not the identity's owner — handing it the phrase gives away the identity itself, permanently and irrevocably. Unpairing does not undo it; deleting the instance does not undo it. **A backup should not cost more than what it protects.**

It had two further consequences that were not obvious:

1. The phrase had to remain on the device forever, because a backup could not be taken without it.
2. Somebody who had dutifully written their phrase down and wanted it removed could no longer back up. The safe behaviour and the recommended behaviour were in opposition.

## Decision

Reverse the direction. The owner's device publishes a **public** key; the agent seals a randomly generated backup key to it and keeps nothing.

- A new key-slot type, `sealed_x25519_v1`, wraps the backup key to an X25519 public key using an ephemeral Diffie-Hellman exchange. The ephemeral private half is discarded immediately, so the machine cannot reopen its own archives.
- The sealing keypair is **derived from the same BIP39 seed the phrase produces**, at a domain-separated HKDF path. Recovery is therefore unchanged from the outside: somebody restoring types their words and never learns sealing was involved. A randomly generated sealing key would be one more thing to back up, and a backup key that must itself be backed up is not a solution.
- It is deliberately **not** the identity's signing key. Reusing a signing key for encryption weakens both, and rotating the identity would silently break every existing archive.
- The archive **names no recipient**. An identity with several owners gets one slot each, and opening it means trying them in turn. Naming them would publish who owns an identity to anyone holding a copy of its backup — the wrong place for that to leak. A slot meant for somebody else fails its authentication tag rather than yielding anything, so trying costs nothing.
- **Any single owner can restore the data.** They are already entitled to it, and requiring several people to assemble before anyone can read a backup only adds a way to lose it. Acting *as* a multi-owner identity is a different question, answered by the signing threshold.

The recovery public key is delivered **with the delegation, during pairing**, rather than configured afterwards. The gap between those two is the one window where a device is running, holding real data, and unable to protect any of it.

Correspondingly, the client no longer sends the phrase at all. A delegated device seals to the keys it was given; a root device reads its own wrapped seed from disk. Both derive the same key the phrase would have derived.

Two related changes follow from the same reasoning:

- **`AND` slot policy is now enforced.** The format could declare it and nothing honoured it, so adding a passphrase made an archive *easier* to open — a second independent door. Under `AND` the slots hold an intermediate secret and the payload key is wrapped again by that secret combined with the passphrase; the passphrase gets no slot of its own, since a slot would be the exact bypass the policy exists to prevent.
- **The recovery words are deleted once their owner confirms they are recorded.** The words and the seed are different things kept for different lengths of time: the seed stays, because every future pairwise contact key, login relationship, asset key and the credential vault derives from it. The words are only an encoding of it.

## Consequences

**Good.** A machine the identity's owner does not control can back up an identity it cannot read. The phrase stops being the price of a routine operation, which is what makes deleting it after recording possible. For an organisation, one slot per signer is the same mechanism with no wire change.

**Costly.** An agent that has neither a seed nor recovery keys must refuse to export rather than write an archive nobody could open — a new failure mode, and the right one. Pairing gained a required field.

**Accepted risk.** Trial decryption across slots is O(recipients). With a handful of owners this is negligible; an identity with hundreds of signers would want an index, at the cost of the privacy property above.

## Alternatives Considered

**Split the backup key across owners with Shamir sharing.** Rejected. It makes reading the data require a quorum, and losing data is worse than an owner reading what they are already entitled to read. Data availability should be forgiving; authority should not.

**Name recipients in the manifest so the right slot can be found directly.** Rejected: the manifest is not encrypted, so it would publish an organisation's ownership to anyone holding its backup.

**Keep sending the phrase and accept it.** Rejected. It is the thing that makes running on hardware you do not control unsafe, and it forced the phrase to live on the device permanently.

## Amendment, 2026-11-15: a slot bound to the file it is in

### Context

A `sealed_x25519_v1` slot wraps the backup key with no authenticated data. That is right while a file's body is authenticated against its whole header, slots included, but then no slot can ever be added to a file, because adding one changes the header and the body no longer opens. A holder of the backup key who is asked to give the file to a new recipient would have to re-encrypt the body.

### Decision

A second slot type, `sealed_x25519_v2`, for a backup whose body authenticates only a fixed preamble and a random 16-byte **file identifier**, not its slots.

- The slot layout is unchanged: ephemeral public key (32 bytes), nonce (12), wrapped backup key with its tag (48).
- The key that wraps the backup key comes from the same X25519 exchange and the same HKDF-SHA256 (salt: the ephemeral public key then the recipient's public key), under its own label, `identity-agent-backup-seal-shared-v2`, in place of `identity-agent-backup-seal-shared-v1`.
- The wrap is AES-256-GCM with the **file identifier as its authenticated data**.

So a slot lifted out of one file does not open in another, a v1 slot is never read as a v2 slot or the other way round, and whoever holds a file's backup key can add a slot for a new recipient without touching the body. The archive still names no recipient (the rule above is unchanged), and any single recipient's slot still opens it.

`UnsealBEKForFile` opens such a slot. The committed vectors for both slot types are in `identity-agent-core/backup/testdata/seal-slot-vectors.json`; an implementation that writes these slots checks its output against them. `SealSlotForFile` writes one, for the per-utility-app keys below.

### Consequences

A file format that uses v2 slots must authenticate its body against the preamble and the file identifier, never the slots, and must draw a fresh random backup key for every file (a holder who is asked to open a file hands back that file's key). Removing a slot only denies access to that recipient; it does not change the key, so a recipient who already holds the key keeps it.

## Amendment, 2026-11-15: a key for each utility app, held in the core

### Context

A utility app that makes backups seals them to a public key and cannot read them back. That key is the Identity Agent's own, and an add-on (a program that runs inside the Identity Agent) shows it to the owner and opens a backup when the owner approves. Deriving the key takes the identity's root seed, from which the identity's signing keys, its pre-rotated next keys and every asset's keys also come. An add-on that held it would put all of them within reach of a bug in the add-on.

### Decision

- **One key per utility app and epoch.** The private key is HKDF-SHA256 over the root seed (salt `identity-agent-backup-seal-salt-v1`), with the label `identity-agent-backup-seal-app-v1`, then the utility app's identifier (its qb64 identifier as ASCII bytes, never a display name) preceded by its length in two bytes, big endian, then the epoch (starting at 1) in four bytes big endian. It is never a person's key (`identity-agent-backup-seal-v1`). One leaked key opens one utility app's files at one epoch. It works for any Identity Agent that holds a root seed of its own identity.
- **The core holds it.** An add-on is given the public key (`BackupSealKeyOf`), which of a file's slots opens (`BackupSlotOpens`), a slot for another utility app's key at an epoch (`ResealBackupSlot`: the caller names the app and the epoch, and the core derives the destination key, so a content key only goes to a key the core holds), and the content key sealed to a restore key (`SealBackupOpenReply`, which refuses a restore key the core itself holds). It is never given the seed, a private key or the content key. `IsOwnBackupSealKey` tells it whether a key is one the Identity Agent itself opens backups with. Epochs are capped at 1024 and a file at 255 slots.
- **Fails closed.** With no root seed of the identity's own, or where the identity's signing key is not the one that seed derives, there is no key; asking for one creates no seed.
- **The reply.** The content key sealed to the restore key: ephemeral public key (32), nonce (12), wrapped key with its tag (48). The wrapping key is HKDF-SHA256 of the X25519 result (salt: the ephemeral public key then the restore key, label `identity-agent-backup-open-reply-v1`), and the wrap is AES-256-GCM with the 32-byte digest of the request as authenticated data, so a reply is for one request and never opens as a slot of either kind.

The committed vectors are in `identity-agent-core/backup/testdata/seal-app-vectors.json`.

### Consequences

The core protects the seed and the content key; it does not decide who receives a content key it is asked to seal to a restore key. That decision, the owner's consent, is the add-on's.

Anyone who holds the root seed, including a signer removed since, can derive every utility app's key offline; the Identity Agent's own archive is sealed to its signers. Keeping the seed in the core removes the online route to it from add-on code, not that one.

## Amendment, 2026-11-30: an owned machine sends a destination only what its owners can open

### Context

The Decision says the sealed slot's ephemeral private half "is discarded immediately, so the machine cannot reopen its own archives." Yet a scheduled archive on a machine that holds its own root seed also carried a slot that seed opens. On a machine with owners, such as an organisation's Identity Agent on a machine its owner rents, every destination therefore held archives the machine could open.

### Decision

- Where owner seal keys are recorded, every archive bound for a destination has owner-sealed slots only. The bytes are checked for this before they are sent, and an archive with any other way in is not sent.
- Nothing on the machine opens such an archive, so it is verified at creation, while the machine still holds the content key, before that key is discarded. The finished archive's writer's mark is checked as a restore checks it, and its body is decrypted with the content key and compared with what was collected. Where the archive is split across holders, the owners' slots hold only the first factor and the content key is reached through the holders' shares; there the envelope is opened with the first factor and every way to reassemble the key is shown to give it back. An archive with no writer's mark is kept but not counted as verified. This proves the archive decrypts and holds what was collected. It does not prove that an owner's key opens the sealed slot, or that a copy at a destination stays intact. Those need a check by an owner's device and a read-back from the destination, which this amendment does not build. Status says which way the newest archive was verified, and health reads red by the age of the last copy off the device.
- A machine with a sealed owner and no seal key sends nothing to any destination, and its status says why.
- An Identity Agent with no owner seals with its own seed, as before.
- Archives already at a destination are not rewritten. The next run sends that destination a full archive sealed to the owners alone.

A copy of the backup for the owner's own computer is made the same way (ADR-050 Amendment 1).

### Consequences

Nothing restores without an owner, which was already so: no restore path ever took a machine's own seed. The machine can no longer reopen what it sends, so its check stops at the content key, before that key is discarded.

## Amendment 4, 2026-11-30: a restore onto a new machine finishes there

### Context

A recovery was activated only after its rotation was recorded, and the only way to record one extended an identity already on the machine. On a new machine there is none until the recovery is activated, so no restore onto one could finish. The keys an owned machine seals its backups to were kept with where it backs up to, which a restore does not carry, so a restored owned machine sealed to nobody, or to whoever's words opened the archive.

### Decision

- **The key history comes from the witnesses**, taken and installed as ADR-061 Amendment 2 says. The archive supplies the data and the seed; the witnesses supply the key history. The person is told how many events came from the witnesses, and of which kinds. A restore whose witnesses cannot all be found in enough number is refused for good, saying which.
- **A restore stops where ownership changed after the backup.** If an establishment event taken from the witnesses names owners, the restore is refused before anything is written, naming the event, because the restored machine would obey the backup's owner. Every other anchor of the taken events that no restored record matches is listed as made after the backup and not on this device.
- **A restore that cannot finish can be abandoned.** Before the import writes anything, it keeps what it will replace. The owner may abandon a restore that began and has not finished, and everything it wrote is put back, on disk and in memory. A machine acting for the owner may not: abandoning is closed to controllers (ADR-050). This is allowed only where the machine held no identity before the restore began.
- **The rotation follows the witnessed tip.** Where the Identity Agent holds the restored identity's key, as one with owners always does, it then makes the recovery rotation itself from that tip (ADR-061 Amendment 2). The recovery counts as done only once the witnesses the log names hold the rotation with receipts to its threshold. Until then it waits, saying why. An activation is written down before the import and at each stage it reaches. One that waits or stops resumes from there and never imports the archive again. It cannot be cancelled once the import has begun, and it is never forgotten as abandoned. The owners' way back into an encrypted volume is given only when the restore finishes. An identity that names no witnesses is told its rotation is held on this machine only. Where the app that signs for the identity holds the key, the restore finishes without a rotation here, and that app makes any rotation through prepare and commit.
- **The owners' seal keys travel in the archive.** They are public. They are carried in the encrypted payload as a section of their own, `backup_seal_keys`, a JSON list of base64 X25519 public keys. This needs no new format version, because an archive names and digests every section and a restore passes over a section it does not know. A restore onto a machine with no seal keys records exactly that set. A machine that already has keys keeps them, and the person is told if they differ from the archive's. An archive made before this carries none. A restore of one records the restoring owner's key only if that key unwrapped one of the archive's `sealed_x25519_v1` slots. Otherwise it records nothing and says the machine has no key to seal to.
- **What the contacts check proves.** A contact's pairwise identifier is the digest of an inception over the two keys the root seed derives at its relationship index. The check builds that inception again from the archive's root seed, which on a machine with owners is the machine's and not the owner's words, and compares the identifier with the recorded one. A contact it makes differently is listed as not reproduced, with the reason. A contact with no pairwise identifier is listed as not checked. Neither is counted as checked, and neither refuses the restore. A contact's own key is not an expectation. The restore is refused only if the identity's own key in force is derived neither from the archive's root seed nor from the words.
- **What a restored machine must be given again.** A restored machine does not get back where it backs up to, whether and when it does, or who holds a share of its recovery. The sign-ins to destinations are sealed to the old machine's hardware. The restore records that it was made, and status lists which of these the machine still lacks until each is given again. Where the machine keeps its data on an encrypted volume, its owners are given a way back into it with its seal keys, as adoption gives them, once the restore finishes. A volume that already has one is left as it is.

### Consequences

A restore onto a new machine can be finished with only the calls a client makes. A backup older than the identity's latest key events still restores, with its key history brought up to date from the witnesses. The archive gains one section of public keys.

## Amendment 5, 2026-11-30: a key for each owner identity

### Context

The Decision says "the sealing keypair is derived from the same BIP39 seed the phrase produces, at a domain-separated HKDF path", one key per seed. An owner handed that one key to every Identity Agent it owns, so each machine held the key to the owner's own backups and to every other machine the owner has, and the key tied every machine to the owner's own identity. An owner's device mints one owner identity for each Identity Agent it owns (ADR-087 decision 8).

### Decision

- **One key per owner identity.** Where the identity being backed up has owners, the key an owner hands it is derived from the owner's seed and the derivation index of the owner identity that owner minted for that Identity Agent (the identity its owner seal names): HKDF-SHA256 over the seed, salt `identity-agent-backup-seal-salt-v1`, label `identity-agent-backup-seal-owner-v1` followed by the index in four bytes, big endian, used as an X25519 private key. It is never the seed's own key (`identity-agent-backup-seal-v1`) or a utility app's (`identity-agent-backup-seal-app-v1`). One key opens one owned Identity Agent's backups.
- **Keyed on the index, so the phrase alone finds it.** An owner identity's identifier also depends on the witnesses chosen when it was minted, so a seed cannot give it back; the index it can. Owner identities are minted from a pool whose base index is **2000001**, one index each, never reused, and that base is part of the contract. A restore from the phrase tries the phrase's own key, then the key at every index from 2000001 to 2001024 against every sealed slot. The bound, **1024 indexes**, is far past what one person mints (one per Identity Agent owned, and a fresh one after a founding is given up, a duplicitous owner log or a break-glass replacement), and searching all of it costs about a thousand derivations per sealed slot. A device mints no owner identity and derives no key past it, and a restore refuses an archive with more than 64 sealed slots before it searches, since each slot costs the whole range, so nothing is sealed that a restore cannot find.
- **The search reveals nothing about which index opened.** It runs to the bound whether or not a key has already opened a slot, and returns only the opened key. A restore that finds no key says that neither the phrase's own key nor an owner key in the searched range opens a slot, never that the phrase is wrong: it cannot tell those apart.
- **An Identity Agent with no owners is unchanged.** It still seals to, and is opened with, the seed's own key.
- **An Identity Agent sealed the old way.** An Identity Agent founded before this amendment seals to its owner's own key, and nothing tells that key from any other, so it is not detected. A restore tries the phrase's own key first, so such an archive still opens, and a machine restored from it records the key that opened it and goes on sealing to its owner's own key. The remedy is to found that Identity Agent again, which gives it the key of a fresh owner identity.

Where Amendment 4 records "the restoring owner's key", it is the key this search found. A check that a restore key is none of the Identity Agent's own (`IsOwnBackupSealKey`) counts every owner key in the searched range as its own. The committed vectors are in `identity-agent-core/backup/testdata/seal-owner-vectors.json`, and `identity-agent-core/contracts/founding/founding-exchange.md` states the key for another implementation.

### Consequences

A machine founded under this amendment that is lost or seized gives away one owned Identity Agent's backups, not the owner's own or any other machine's, and two such machines one person owns hold unrelated keys. A machine sealed the old way, or restored from an archive sealed the old way, still holds its owner's own key until it is founded again. The base index of the owner identity pool can no longer move without a new label. A device that has lost both its store and its own backup restarts that pool at the base; before it mints again it has to pass every index an owner identity of its seed already holds (ADR-087, "The way out"), or a new owner identity would share an earlier one's index, and with it its keys.

## Amendment 6, 2026-11-30: an owner's device approves a restore onto a new machine

### Context

An Identity Agent with owners keeps its key in its machine's root seed, and since the amendment of
2026-11-30 its archives are sealed to its owners alone. The only way to restore one was to type an
owner's recovery phrase into the restore. That phrase is the root of the owner's own identity, and
the restore runs on software and a machine that are not the owner's device. An owner's device can
open its own slot and needs to give away nothing but the one archive's content key.

Below, **M** is the identity being restored and **X** the owner identity that owns it (ADR-087).
The exact texts, encodings, limits, ordered checks and refusal codes are in
`identity-agent-core/contracts/recovery/recovery-exchange.md`, which is the one place they are stated.
This amendment states the decisions.

### Decision

**Three parties.** *The new machine* holds no identity, has been told to expect this restore
(ADR-034 Amendment 3), and is the only party that ever holds the content key or M's data. *A computer
carrying messages*, such as the owner's desktop acting as a controller, hands the machine the archive
and the claim token, shows the code the owner's device scans, and reads the exchange's status. It
holds no key, signs nothing, is believed for nothing, and never receives the content key or M. *The
owner's device* holds X's keys and the seed the owner seal key comes from (Amendment 5), and releases
nothing until its checks pass.

**What an archive of an Identity Agent with owners carries.** Its clear header gains five fields:
where M's key log stood when it was made (`kel_sn`, `kel_said`), the ciphertext's digest, a
commitment to the content key, and M's own signature (`identity_sigs`) over a short archive text.
That text names M, the place in M's log, the creation time, the ciphertext's digest, the commitment,
and the digest of the rest of the header, so M's signature covers every slot, the policy and the
writer's key. M signs first and the writer's mark is then made as today, so the mark covers M's
signature and its check does not change.

**The signature is the machine's own key alone.** It is one indexed signature by the writing
machine's own key, at that key's place in M's key state in force at `kel_sn`, never M's whole signing
threshold. After an ownership ceremony the owners' keys are in M's key state beside the machine's,
with every key required, and a daily backup cannot wait for the owners to co-sign. The machine's
key is at index 0 of every key state in which it holds one (a founding by an exchange has one key;
an ownership ceremony puts the identity's own key first), so the signature is at index 0 and the
owner's device checks it against that key, telling it from the owners' keys by the log alone. The
signature proves the archive was made by the machine that holds M's own key at that point in M's
history, and a restore checks again, after decrypting, that the archive's root seed derives that
very key. It does not prove the owners agreed to this backup; they need not, since they approve the
restore. A machine whose key is not at index 0 of M's key state (M's keys were handed to its
owners, so it holds none) writes its archive without these fields; that archive is not eligible for a restore by approval, and the
machine's backup status says so and why. The form of a signature follows its key's type. A
production build today writes and accepts Ed25519 only, because the engine refuses a post-quantum
key in an establishment event; the indexed post-quantum form is the engine's own when it lands. The header's byte form is fixed in the contract, so
another implementation can write and check it. The fields are optional in the format,
`format_version` stays 1, and an archive without them reads and restores as before.

**Checked when made.** Where an archive is checked at creation (the amendment of 2026-11-30), the
check also verifies M's signature against the machine's own key log, the commitment against the
content key it still holds, the ciphertext's digest, and that the archive is one this exchange
restores. An archive that fails is not sent or handed over.

**What the content key travels in.** HPKE (RFC 9180), base mode, DHKEM(X25519, HKDF-SHA256),
HKDF-SHA256, AES-256-GCM, sealed to a restore key the machine made for this exchange alone. Its
associated data is built only from values both sides hold before anything is sealed: the exchange,
the restore key, the header's digest and X. X then signs the approval, which names the sealed key's
digest. Nothing is circular.

**What the hardware vouches for.** The machine's report covers the `IA-BOX-RESTORE-V1` binding: the
exchange, its purpose, the restore key, the machine's backup signing key, the header's digest, its
expiry, and the origin at which it is reached, together with a fresh nonce from the owner's device.
The owner's device checks the report before it asks anybody anything about M or opens any slot: the
binding, debugging off, an accepted measurement, a firmware level at or above a minimum, and last the
AMD signature chain, which is the only step that goes to the network, as at founding. The minimum
firmware level travels in the same signed measurement list the device already trusts (ADR-076,
ADR-078), so the publisher raises it by issuing the next list. A production build never accepts a
development attestation. The same check, in the same order, serves founding. The device must reach
the machine itself to ask for the report with its nonce; a device that cannot reach the machine
cannot restore.

**What the owner identity signs.** One approval, by the keys X's own log puts in force and to X's
threshold, naming every value that decides the outcome: the purpose, the exchange, its expiry, the
machine's origin, restore key, backup signing key and measurement, the device's attestation nonce,
M, the archive's header and ciphertext digests and its place in M's log, X, the tip of M's log the
device read from M's witnesses, and the sealed key's digest. The contract says which of these the
machine supplies itself and which it takes from the approval and then checks. Approvals travel as a
list; today the machine refuses any list that is not exactly one.

**What the person is shown.** Whether this is a restore that goes live or a check that wipes; which
identity, by the name the device holds; the archive's date and age, whether M changed after it, and
whether the device has seen a newer archive of M; where the machine is (its origin) and that its
software is accepted; and the six-digit number. The number connects two screens. It does not stop a
machine somebody else set up, which shows a matching number of its own.

**Freshness of the archive.** Several archives can share one place in M's log. The device keeps the
creation time of an archive of M once the machine has answered that it went live or passed a check,
or once the owner saved it as the owners' copy, never on an offer alone, since a forged archive
dated in the future would otherwise make every real archive look older. It says when the one
offered is older than the newest it kept. Nothing proves no newer archive exists; the
owner chooses which file to restore.

**M is checked from M's witnesses, never from a copy the carrier supplied.** The device and the
machine each read M's log from M's witnesses. The machine's tip must equal the one the device
approved, place and digest, or it refuses: the log moved, so something still acts as M. X's log is
read the same way where X names witnesses, and is otherwise judged as ADR-087 decision 4 judges it.
The recovery rotation is made from that tip and no other.

**Only a correct approval moves the exchange.** The routes are reached without authentication, and
the exchange identifier is on a screen. Requests are bounded in size; checks that need no network
come first; a request that is not a correctly signed approval by the expected owner identity is
answered with a code and changes nothing. Once a correct approval is accepted, the exchange either
goes on or ends refused; witnesses that do not answer are waited for, within a stated time, and do
not end it.

**What is written, and when.** Nothing of M is written to the machine's store before every check that
can refuse without writing has passed: the approval, both logs, the archive's origin and content, the
seed's keys, ownership not changed, and the contacts check. Then the restore of Amendment 4 runs: the
import is written, staged, on the machine's sealed volume, and the recovery rotation is made and
receipted after it. Between the import and the receipts the machine does not answer as M or publish
an address: it answers only the restore's own routes, its health and the recovery session routes
(Amendment 8). A restore that cannot finish there waits and resumes, or is abandoned by X's signature
(ADR-050 Amendment 2), which puts back the empty machine. The content key is held in memory only and
is not needed again once the import has begun.

**Going live.** As a restore already does, the machine installs the witnessed log, imports, records
its root seed as its own and never as from a phrase, makes the recovery rotation from the witnessed
tip (ADR-061 Amendment 2), waits for its receipts, and gives the owners their way into an encrypted
volume. Added here: it then publishes its new address signed by M (ADR-062) and makes a new archive
sealed to the owners at once. The owner's device checks the new address proves M's key (ADR-087
decision 5) and records the address and measurement against M. M's backup signing key is unchanged,
since it is derived from the same seed. The machine signs every answer about the exchange with the
key its offer was attested with, kept with the exchange after the import replaces the seed it came
from, never with a key the restored seed derives, which the old machine could also derive.

**The check run.** The same exchange with the role `backup_check`, onto a fresh machine told to
expect a check. It runs the same checks, decrypts and checks the restored data in memory or on its
sealed volume, never on unencrypted disk, swap or logs, writes nothing durable, sends nothing to a
witness and answers as M to nobody. It then wipes, answers with a signed result, and is spent. A
crash leaves nothing to clean that its sealed volume does not lose with its key. It proves this
owner's key opens this archive, the copy is intact, and current software restores it on another
machine. The old machine answering is expected, and the log moving is not a refusal here.

**A recovery phrase is never accepted by this exchange,** and the phrase routes refuse an archive this
exchange restores. That refusal is policy, not cryptography: the phrase still derives the owner seal
key, and other software can open the slot with it. An owner archive this exchange does not restore
(a delta, a split, one with a passphrase layer, one made before this amendment) still opens with the
phrase, as before.

**When the old machine still answers,** the device refuses a restore. It cannot tell a stopped machine
from one a network attacker hides, so this is a probe, not a proof. Where the device holds no address
for M, it says it cannot check, and the person must say M is stopped; it does not yet look for the
newest address M signed (Amendment 8, limit 8).

**Which machine the owner meant.** The device proves the machine is genuine, runs accepted software
on accepted firmware, and is reached at the origin the person is shown. It cannot tell one genuine
machine from another: without somebody outside the exchange vouching for which machine was set up for
this owner, the binding is the person's own knowledge of the machine and nothing more. The device says
so in those words before the person approves. A provider's signed statement that closes this is not
specified yet (gap 1 under Consequences). Where there is no provider, on somebody's own hardware, the
person's knowledge is the whole of the binding and always will be. A device that recorded M's old
backup signing key compares it with the archive's writer key; a device that did not relies on M's
signatures, which prove the same origin. Neither says anything about the new machine.

**Refusals are codes,** listed in the contract with the party that gives each. A screen words them.

**Not built, and what the format allows for it.**
- *Keys derived through a new founding salt after a restore.* This is what ends the old machine's
  power (below). Not built.
- *More than one owner's approval as a cryptographic threshold.* The approvals are a list, each with
  its own sealed key, and each slot already has `threshold_m` and `threshold_n`; a policy `threshold`
  would make each slot hold a share. Until then any single owner restores, as the Decision says.
- *A waiting period, or notice to other owners.* The machine's own restore wait exists and is off on
  a new machine.
- *A machine that cannot prove what it runs.* Refused by a production device.
- *An archive split across holders, or with a passphrase layer.* Refused by this exchange.

### Consequences

The owner's phrase stays on the owner's device. The content key goes only to a machine whose hardware
vouches for the key it is sealed to, for one archive, one exchange and one origin, and only after the
device and the machine have each proved from both key logs, read from their witnesses, that X owns M.

**What this protects against, and what it does not.** It protects an Identity Agent whose machine is
lost or destroyed. It does not protect against a machine that is stolen and still running. That
machine keeps M's root seed and founding salt. It can block a restore by signing as M, since the
device then sees M answering. After a restore it can derive the keys the recovery rotation put in
force and sign as M, on the current history. "M is really lost" is a liveness probe a network
attacker can fake. The follow-up that closes this is moving a restored M to keys derived through a
new founding salt, held only by the new machine.

**Somebody with the hardware in their hands.** Confidential computing keeps the provider and
whoever rents the machine out of its memory only as far as the processor and its firmware hold.
Somebody who holds the machine physically, or the provider operating it, may read memory through
attacks on firmware with known flaws or through physical attacks on memory. The minimum firmware
level refuses known-flawed firmware the publisher has listed; it cannot refuse a flaw nobody has
published, and no check here stops a physical attack on a machine somebody holds.

**Gap 1: the machine is not bound to the owner who meant it.** A carrier that is not the owner's
can show a code for a genuine, attested machine it rents, and every check passes. Meanwhile the
renter gains custody: it can switch M off, see when and from where M is contacted at its new
address, and hold M hostage to the rent. With physical access and flawed firmware it may gain more
(above). It cannot otherwise read M or act as M, and the owners' way into the volume is sealed to
the owners. What closes this is a relationship proved by both sides: the owner identity signs the
request to rent a machine for M, before it is rented, naming the provider the owner chose; the
provider signs a statement naming that request and the machine it rented, by its attested key; the
device checks both against the provider the owner chose and shows the provider by name. No provider
signs anything about a machine today, and renting one takes no signature from the owner, so this
needs the owner's device to take part before the machine exists, and a provider to sign. Until it is
built, an M held hostage is restored again once it stops answering, and moving a running M by the
owner's signature is not built either.

**Policy chosen here, not protection.** Any single owner can restore. There is no wait and no notice
to anybody else. A tricked owner whose machine is really down can restore M onto somebody else's
hardware (gap 1).

## Amendment 7, 2026-12-01: where the witnessed log is read from, and where a check keeps its scratch

### Context

Amendment 6 says: "The device and the machine each read M's log from M's witnesses." It does not say
where each learns which witnesses those are. It says a check run "decrypts and checks the restored data
in memory or on its sealed volume", without saying which. And it says the device checks "a firmware
level at or above a minimum", without saying what a device does whose list names none.

### Decision

- **The machine reads M's log after it decrypts the archive.** Only the archive's own log names M's
  witnesses; the approval carries no copy of M's log. The machine checks the approval and opens the
  content key first, decrypts into memory, and then reads M's log from the witnesses the archive's log
  names. Nothing is written before every check that can refuse without writing has passed, as
  Amendment 6 says.
- **The owner's device reads M's log from the inception it checked when it founded M.** A device with
  no such record does not approve.
- **Where a check run keeps its scratch.** Where the machine's data directory is on its sealed volume
  (the question the sealed volume's protection of the seed asks), the archive's database is unpacked
  and migrated in a scratch place there, if the volume has room, and erased afterwards. On any other
  machine nothing is unpacked: the check stays in memory and the database is checked by its header
  only. Nothing of the archive is written to unencrypted disk or a log, and what is decrypted is
  wiped from memory after the check; the memory is not locked, so swap is not prevented. This
  replaces Amendment 6's "never on unencrypted disk, swap or logs".
- **A device whose list names no minimum firmware level.** A production build refuses. A development
  build goes on and says, in what it shows the person, that the firmware was not checked.

The contract, `identity-agent-core/contracts/recovery/recovery-exchange.md`, states the order and the
codes.

## Amendment 8, 2026-12-01: a restore by approval goes live, and its limits

### Decision

- **After every check a check run makes,** a restore with the role `restore_identity` takes the one
  path every restore takes (Amendment 4, ADR-061 Amendment 2): the witnessed log installed, the
  archive imported, the recovery rotation, its receipts. The rotation is made from the tip of the
  identity's witnessed log the owner approved, and from no other: a log that ends elsewhere by then
  is refused (`log_not_as_approved`).
- **Until the witnesses hold the rotation with receipts to its threshold,** the machine answers as
  nobody: every route but the restore's own, its health and the recovery session routes answers 503,
  it publishes no address (its own, or a pairwise identity's when a URL relay reports a change), and
  it takes no backup. A machine that already holds an identity when the restore would begin is
  refused (`machine_holds_an_identity`) and left as it is.
- **Before it answers `live` it checks what that says:** it holds the identity the exchange was for
  and its key, the identity's log holds the rotation made from the approved tip (the approval is
  kept with the exchange), and the witnesses hold it with receipts. Then it publishes its address,
  signed by the identity (ADR-062), answers `live`, and only then makes a new archive sealed to the
  owners, so the archive holds no live exchange. A restore never imports an exchange that was live
  where its archive was made.
- **Only the exchange carries the restore on.** The machine's recovery routes refuse to finish,
  cancel or record a rotation for its session. An owner may abandon it there: what it wrote is put
  back and the exchange is refused `abandoned`.
- **A restore refused at any step after the approval writes its code beside the restore before
  anything is put back,** then puts back whatever its import wrote, so the machine is as it began: no
  identity, and the root seed of its own it held before. The exchange ends refused only once the
  machine is so; until then it stays `restoring` with its code, and the machine answers as nobody. A
  machine that stops part-way through a put-back finishes it when it starts, whether or not the
  exchange's own record survived. A refused restore is not spent and leaves the machine's
  expectation as it was (ADR-034 Amendment 3); only a restore that goes live takes it. The
  expectation is held in memory, so after a restart whoever set the machine up tells it again.
- **A restart carries a restore on from where it stopped.** Past the import it carries on, since the
  content key is not needed again; part-way through the import it puts back what was written and is
  refused `interrupted`; finished and not yet marked live, it goes live once the checks before
  `live` pass, waiting for witnesses that cannot be asked for as long as it runs. It stays
  `restoring`, refused, only where a fact of the machine fails (limit 19); a finished restore is
  never refused once nothing is left to put back. Before the import the
  exchange ends, since the content key is held in memory only. The restore's session is named by its
  exchange, so a restart finds it by the exchange alone.
- **The answers about a restore stay signed by the key its offer was attested with,** kept with the
  exchange after the import replaces the seed it came from, and after the exchange ends `live`. An
  exchange that ends any other way erases it: the seed it comes from is still the machine's, or has
  been put back.
- **The owner's device records where the restored identity now runs,** what that hardware reported it
  runs, and that the hardware proved itself (not for a development report), in place of what it held
  for the lost machine, or as a new record where it held none. What it approved is kept on its store,
  public values only, so it learns the outcome after it restarts.
- **The owner's device** refuses while the identity proves its key at the address the device holds
  for it (`still_running`), and says when it holds none, so the person must say it has stopped; it
  sends no approval until they do (`stop_not_confirmed`). It
  believes `live` only once the new address proves the identity's key in force, read again from the
  identity's witnesses, and then moves its record of the identity there.
- **A restore that goes live is refused for two key states,** by the device before it approves and by
  the machine before it writes: an identity whose key state at the tip names no witnesses
  (`no_witnesses`), and one whose key state holds more than one key (`more_than_one_key`).
- **Any single owner restores,** as the Decision says. The approval request carries exactly one
  approval.

### Limits

Each limit says which kind it is: a known fix not built yet, accepted by design, or no fix known.

1. **One owner's approval is enough.** With more than one owner, one owner's approval alone restores
   the identity onto a machine of that owner's choosing. *Known fix, not built:* each owner's slot
   holds a share of the content key, so that a threshold of owners' approvals is needed to open it.
2. **A machine that is stolen and still running.** It keeps the identity's root seed and founding
   salt. It can block a restore by answering as the identity, and after a restore it can derive the
   keys the recovery rotation put in force and sign as the identity. *Known fix, not built:* a
   restored identity moves to keys derived through a new founding salt held only by the new machine.
3. **"Still running" is a probe.** A network attacker can hide an address that still answers, and
   nothing proves a machine is gone. *Accepted by design:* the probe stops the ordinary mistake, and
   limit 2's fix is what ends a machine that comes back.
4. **The owner's device cannot tell one genuine machine from another** (Amendment 6, gap 1).
   Somebody else's genuine rented machine passes every check; its renter gains custody of the
   identity's machine. *Known fix, not built:* the provider's signed statement naming the owner's
   signed request and the machine it rented.
5. **Somebody with the hardware in their hands.** The minimum firmware level refuses firmware with
   published flaws; an unpublished flaw or a physical attack on memory is not refused. *No fix known*
   within the exchange.
6. **The minimum firmware level is not yet read from the signed measurement list,** so a production
   device refuses every restore and check (`tcb_policy_missing`). *Known fix, not built:* the list
   carries the minimum beside each measurement.
7. **A device with no record of the owner identity it holds for the identity** refuses
   (`not_an_owner`). *Known fix, not built:* finding the owner identity again from the seed alone
   (ADR-087, "The way out"), and reading the identity's inception from its witnesses in place of the
   record of the founding the device kept, which the device checks the archive against.
8. **A device with no address recorded for the identity** cannot ask whether it still runs, and asks
   the person. *Known fix, not built:* reading the newest address the identity signed from its
   witnesses.
9. **What is decrypted is wiped, but the memory is not locked,** so swap is not prevented (Amendment
   7). *Known fix, not built:* locked memory for the decrypted archive.
10. **Off a sealed volume a check reads the archive's database by its header only** (Amendment 7).
    *Accepted by design:* nothing of the plaintext goes to unencrypted disk.
11. **The new archive after a restore is made on the machine,** not sent anywhere: where the machine
    backs up to is not restored and must be given again (Amendment 4). *Accepted by design.*
12. **An address that could not be published** leaves the identity live with its old address still
    published until it is published again; the owner's device follows the origin it approved.
    *Known fix, not built:* publishing again until a witness holds it.
13. **Witnesses that do not answer for 24 hours** end the restore refused, and what its import wrote is
    put back. *Accepted by design:* the identity's history must be read before anything is restored.
    A restore refused after its rotation reached any witness has still rotated the identity: the
    rotation stays with those witnesses, and the next restore of the same archive adopts it, since the
    archive's seed derives its keys. Where fewer witnesses than the threshold hold it, the witnesses
    no longer agree on the identity's log, and every later restore waits on them, since nothing sends
    that rotation on to the rest. *Known fix, not built:* a restore that finds a rotation of its own
    seed held by some witnesses sends it on to the others, as an owner's log is sent until its
    witnesses hold it whole.
14. **An older archive can be restored.** Somebody who holds an older valid archive of the identity
    can hand it to the machine; where the device has seen no newer one, nothing says a newer one
    exists, and the identity's data goes back to that date (deleted things return) while its key
    history is current (Amendment 6). *Known fix, not built:* the identity anchors each archive's
    header digest in its key log, so the device reads the newest from the witnessed log.
15. **The offer can be read until it attests no more.** The machine attests at most 16 nonces for an
    exchange, so anybody who learns the exchange identifier can read the offer 16 times and stop the
    owner's device from getting a report until the offer expires. *Known fix, not built:* a read of
    the offer needs a secret carried only in the code the machine shows, beside the exchange
    identifier.
16. **An identity that names no witnesses is not restored by approval** (`no_witnesses`): nothing
    outside the machine would hold its recovery rotation, and nothing shows an older archive, a
    second machine, or a rotation the old machine made. *Known fix, not built:* restore it on an
    explicit statement by the owner, shown in the consent, that the identity has stopped and this is
    its newest archive, or once the identity anchors its archives' digests in its key log (limit 14).
17. **Work an add-on runs is not held while a restore goes live.** From the import to `live` the
    machine answers only the restore's own routes, its health and the recovery session routes; it
    anchors nothing, sends nothing of the identity's log but the restore's rotation, publishes no
    address, takes no backup, revives no asset identity, and holds back the work a start begins for
    the identity until the restore goes live. An add-on a downstream build includes that was already
    running when the import began runs on, and may read the restored identity. *Known fix, not
    built:* the identity is kept apart, out of the store the rest of the Identity Agent reads, until
    it goes live.
18. **An identity whose key state holds its owners' keys is not restored by approval**
    (`more_than_one_key`). The recovery rotation is made with the machine's key alone. Run against
    the key engine, it is refused where the owners' commitments must also be opened, and is added,
    dropping the owners' keys from the key state, where the machine's commitment alone meets the next
    threshold. *Known fix, not built:* the recovery rotation is prepared on the machine and co-signed
    by the owners through prepare and commit, as the ceremony that added them was.
19. **A finished restore whose machine no longer holds what live announces stays `restoring`.**
    Where the machine does not hold the identity, its key, or the rotation from the approved tip once
    nothing is left to put back, it answers as nobody and is neither live nor refused, and only
    erasing its store frees it. *Known fix, not built:* keep the import's record until the exchange
    ends, so such a machine can still be put back.

The contract, `identity-agent-core/contracts/recovery/recovery-exchange.md`, states the codes.
