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
open its slot itself and needs to give away nothing but the one archive's content key.

Below, **M** is the identity being restored and **X** the owner identity that owns it (ADR-087).
Exact texts, digests and encodings are in `identity-agent-core/contracts/recovery/recovery-exchange.md`.

### Decision

**The three parties.**
- **The new machine** holds no identity and has been told to expect this restore (ADR-034
  Amendment 3). It receives the archive, proves what it runs, and is the only party that ever holds
  the content key or M's data.
- **A computer carrying messages**, such as the owner's desktop acting as a controller. It hands
  the machine the archive and the claim token, shows the code the owner's device scans, and reads the
  exchange's status. It holds no key, signs nothing, and never receives the content key or M.
- **The owner's device**, which holds X's key and the seed the owner seal key is derived from
  (Amendment 5). It checks everything below before it releases anything.

**What the archive's clear header carries.**
- Today: `identity_aid` (M), `created_at`, the key slots, the slot policy, the section digests, and
  the writer's mark (`written_by`, `writer_key_b64`, `auth_tag_b64`), an Ed25519 signature by the
  machine's backup signing key over the header and the whole ciphertext.
- Added, on every archive an Identity Agent with owners writes:
  - `kel_sn` and `kel_said`: the place and digest of the latest event of M's key log when the
    archive was made;
  - `ciphertext_digest_qb64`: the Blake3-256 digest of the ciphertext;
  - `content_key_commitment_b64`: HMAC-SHA256 keyed by the content key over a fixed label;
  - `identity_sigs`: M's signatures, by the keys in force at `kel_sn` and to their threshold, over
    the archive text, a short text in the one form of `contracts/founding/founding-exchange.md`
    built from the fields above, `created_at`, M and whether the archive is complete.
- M signs first; the writer's mark is then made over the header with M's signatures in it, as the
  mark is made today. So the mark covers them, and neither the mark nor its check changes.
- M's signature proves the archive is M's from M's public key log alone, without a record of the
  machine that wrote it and without the body. The commitment lets the device check the key it opened
  without the body. No owner is named: the owners in force at `kel_sn` are in M's own log.
- The fields are optional in the format and `format_version` stays 1. An archive without them reads
  and restores as before. A reader built before them refuses a header that carries them, since it
  cannot reproduce the header's bytes, which fails closed.

**What the new machine offers.** When the carrier begins the exchange with the archive and the claim
token, the machine keeps the archive, checks its header is complete and canonical, and mints the
exchange: an identifier, an expiry 15 minutes ahead, and a fresh X25519 **restore key** held in
memory only. Its offer carries the header bytes, the restore key, its backup signing key, the
purpose (`restore_identity` or `backup_check`, as it was told), the expiry and, on sealed hardware,
an attestation report bound to `IA-BOX-RESTORE-V1`: a digest over the exchange identifier, the
purpose, the restore key, the backup signing key, the header's digest and the expiry. Binding the
header's digest ties the hardware's statement to this one archive. Freshness comes from the restore
key, made for this exchange, as a founding's comes from its offered keys.

**What the owner's device checks, in this order, stopping at the first failure.**
1. **The archive is one this exchange restores:** the header is canonical and carries every added
   field; it is complete (a full archive that restores on its own); every slot is sealed to an owner
   (`sealed_x25519_v1`), the policy is `or`, and there is no passphrase layer and no holders' split.
2. **This device owns M:** it holds X for M, X is not given up for another Identity Agent, and M is
   owned by X as ADR-087 decision 3 decides. With no record, the device finds X as ADR-087's "The
   way out" does.
3. **M is really lost** (`restore_identity` only): the device asks the address it holds for M to
   prove M's key in force (ADR-087 decision 5). If it does, the device refuses.
4. **The archive is M's, and where it stands:** M's key log, read from M's witnesses, verifies, holds
   `kel_said` at `kel_sn`, and M's signatures check against the keys in force there. Where the device
   recorded the machine's backup signing key, the header's writer key equals it. Where M's witnesses
   hold later events, the device says the archive is older and since when. A later establishment
   event that names owners is refused, as a restore refuses it (Amendment 4). Without an answer from
   M's witnesses the device does not approve; it waits.
5. **The new machine is safe:** the same check as at founding, in the same order, against the
   restore binding: the report data, debugging off (allowed in a development build), an accepted
   measurement, and last the AMD signature chain; and the offer has not expired. One function
   serves founding and restore.
6. **It can open the archive:** the device derives the owner seal key of X (Amendment 5), opens its
   slot, and checks the key against the commitment. It holds the key in memory only, and wipes it if
   the person does not approve.
7. **The person approves,** shown M, the archive's date, whether it is older than M's latest change,
   the software the machine runs, and a six-digit number the carrier also shows. The number connects
   the two screens; it does not stop a tricked approval, which step 3 is for.

**What the owner's device sends.** The content key, sealed to the restore key by HPKE (RFC 9180),
base mode, suite DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, with a fixed info label and
the approval text's digest as associated data. And the approval: one text, in the one form, signed by
X with the key X's log puts in force, naming every field that decides the outcome: the exchange, its
expiry, the purpose (as `role`), M, X, the header's digest, the ciphertext's digest, `kel_sn` and
`kel_said`, the tip of M's log the device read from the witnesses, the restore key, the machine's
backup signing key, the measurement it accepted, and the digest of the sealed key. With it go X's key
log and a copy of M's key log as the device read it. Approvals travel as a list; today it holds one.
A device that refuses may send a decline, signed by X, carrying the reason's code, so the carrier can
say why.

**What the new machine checks before it opens anything.**
1. The exchange is the one it holds, not expired, and the role is the purpose it was told.
2. The approval text is rebuilt from the machine's own values (exchange, expiry, restore key, backup
   signing key, header and ciphertext digests, measurement, and the header's M and place) and is
   byte-identical to what X signed.
3. X is the owner identity it was told to expect. X's log verifies and X's signature checks.
4. M's log, as M's witnesses hold it, verifies; it holds `kel_said` at `kel_sn`; M's signatures over
   the archive text check; X is in M's owner set in force and X's log anchors it (ADR-087 decision 3);
   no establishment event after `kel_sn` names owners; and the witnesses hold nothing beyond the tip
   the device approved. A log that moved after the approval is refused: something still acts as M.
5. The ciphertext's digest is the header's, the writer's mark checks with the header's writer key,
   the sealed key's digest is the one signed, the key opens, and it matches the commitment.

**After decryption, before anything is written.** The restore runs as Amendment 4 says, from a
content key in place of a phrase, and these checks are added: the archive restores M and no other
identity; its key log is the witnessed log up to `kel_sn`; and the backup signing key its root seed
derives is the header's writer key, which proves a machine holding this seed wrote it. Everything
Amendment 4 checks still holds, in its order: the witnessed log, the stop where ownership changed,
the keys the seed derives through the founding salt, the contacts check with the archive's own seed,
and the seal keys the archive carries. Decryption works on a scratch copy; any refusal up to here
wipes it and the content key, answers the exchange as refused with a code, and leaves the machine
with no identity.

**Then it goes live.** As a restore already does, it installs the witnessed log, imports the
archive, records its root seed as the machine's own and never as from a phrase, makes the recovery
rotation from the witnessed tip (ADR-061 Amendment 2), waits for its receipts, and gives the owners
their way back into an encrypted volume. Added here: it then publishes its new address signed by M
(ADR-062), and makes a new archive sealed to the owners at once, since every older archive holds keys
no longer in force. The import is staged and resumes after a restart; the content key is
not needed again once the import has begun. A restore that began and cannot finish is abandoned by
the owner, X by its signature (ADR-050 Amendment 2). The machine's own wait before a restore
finishes is its own setting, off unless its owner turned it on, so a new machine has none. The
owner's device then checks the new address proves M's key (ADR-087 decision 5) and records the new
address and measurement against M. M's backup signing key is unchanged, because it is derived from
the same root seed.

**A recovery phrase is never accepted by this exchange.** The phrase routes refuse an archive that
carries M's signature and only owners' slots, and say it is restored by an owner's approval from
their own device. An archive made before this amendment still opens with the phrase, as before.

**The check run.** The same exchange with the role `backup_check`, onto a fresh machine told to
expect a check. It runs every check above, decrypts into scratch, and checks the restored data as a
restore would, without writing anything durable: no store, no rotation, nothing sent to a witness, no
key proof as M. It then wipes the scratch copy and the content key, answers with a signed result, and
is spent. It proves this owner's key opens this archive, the stored copy is intact, and current
software restores it on a machine other than the one that wrote it. The old machine answering is
expected here and is not a refusal.

**Refusals are codes,** stable strings listed in the contract, each with the party that gives it.
A screen words them; nobody parses a sentence.

**When the old machine still answers.** The device refuses (step 3). If the old machine comes back
after a restore, it still holds the same root seed and founding salt, so it can derive the keys the
recovery rotation put in force and sign as M; anything it signs is a second history, which witnesses
and watchers see as duplicity. The old machine must be destroyed with whoever provides it. Moving a
restored identity to keys derived through a new founding salt, which ends this, is not built.

**Not built, and what the format already allows for it.**
- *More than one owner's approval as a cryptographic threshold.* The approvals are a list, each with
  its own sealed key, and `slot_policy` is a string with `threshold_m` and `threshold_n` already in
  each slot; a policy `threshold` would make each slot hold a share. Until then any single owner
  restores, as the Decision says.
- *A waiting period, or notice to other owners, before a restore goes live.* The machine's own
  restore wait exists and stays off on a new machine.
- *A machine that cannot prove what it runs.* A development build stands a development attestation
  in for one; a production device refuses it.
- *Moving to fresh keys after a restore,* above.
- *An archive split across holders, or with a passphrase layer.* Its owner slot does not give the
  content key, so this exchange refuses it.

### Consequences

The owner's phrase stays on the owner's device. The content key goes only to a machine whose
hardware vouches for the key it is sealed to, for one archive and one exchange, and only after the
device and the machine have each proved from both key logs that X owns M. An Identity Agent with
owners signs every archive as itself. A restore needs M's witnesses to answer, as Amendment 4
already required. Until fresh keys after a restore are built, a restored identity is only as safe as
the destruction of the machine it left.
