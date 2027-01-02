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
**Amended:** 2026-12-01 — Amendment 9: a device with no owner whose root seed is not the one a recovery phrase produces writes a backup only that device opens, and says so; a seed a device made for itself gives way to the phrase's while nothing depends on it (see "Amendment 9, 2026-12-01: a root device whose seed is its own" at the end)
**Amended:** 2026-12-01 — Amendment 10: a root seed reaches a device by one of three acts and nothing else makes or replaces one; the core is told what kind of device it runs on before it starts; an identity is first recorded only where the stored seed makes its key; what a backup status may say depends on the kind of device, and a backup only its writer could open is not written. It supersedes parts of Amendment 9 (see "Amendment 10, 2026-12-01: where a root seed may come from, and where an identity may be recorded" at the end)
**Amended:** 2026-12-05 — Amendment 11: an owner's key is found from bytes in the archive, not by a search (see "Amendment 11, 2026-12-05: an owner's key is found from bytes in the archive, not by a search" at the end)
**Amended:** 2026-12-07 — Amendment 12: an organisation's recovery rotation is signed by its owners; a machine takes no restore by recovery words, only by its owners' approval; a restore by approval waits for the owner's device to sign; a machine is recorded where its seed makes the key an organisation's establishment event lists first; a waiting machine may take a lost machine's place; a restored machine makes its new key through a salt of its own, which the machine it replaces cannot make; an owner's device signs a new machine key only as somebody with standing proposed it (see "Amendment 12, 2026-12-07: an organisation's owners sign its restore" at the end)
**Amended:** 2026-12-08 — Amendment 13: a copy is made again when what only a backup brings back changes (at the end)
**Amended:** 2026-12-11 — Amendment 14: every archive is signed by its identity, and a restore checks nothing else about who wrote it (at the end)
**Amended:** 2026-12-22 — Amendment 15: every owner's key opens an owned Identity Agent's backups, and a copy a day old is made again (at the end)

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

- **The key history comes from the witnesses**, taken and installed as ADR-061 Amendment 2 says. The archive supplies the data and the seed; the witnesses supply the key history. The person is told how many events came from the witnesses, and of which kinds. A restore whose witnesses cannot all be found in enough number is refused for good, saying which; where it can then be neither abandoned nor cancelled, it waits for them.
- **A restore stops where ownership changed after the backup.** If an establishment event taken from the witnesses names owners, the restore is refused before anything is written, naming the event, because the restored machine would obey the backup's owner. Every other anchor of the taken events that no restored record matches is listed as made after the backup and not on this device.
- **A restore that cannot finish can be abandoned.** Before the import writes anything, it keeps what it will replace. The owner may abandon a restore that began and has not finished, and everything it wrote is put back, on disk and in memory. A database that is open while the restore runs, whichever it is, is put back through SQLite, so whoever has it open goes on with what it held before, and nothing of the archive stays in its free space or its log (`TestADatabaseThatIsOpenIsPutBack`). One the restore made is removed, or emptied and left where somebody has it open or has written to it. A database where the archive has a file that is none is moved aside and moved back, and the files beside a database that SQLite cannot use are put back with it (`TestAnOpenDatabaseWhereTheArchiveHasAFileIsKept`, `TestWhatWasBesideADatabaseIsPutBack`). The activity log is put back whether or not the archive has one, so what is recorded while a restore is under way goes with it (`TestWhatIsRecordedDuringARecoveryIsPutBack`). An import that failed after it began writing is such a restore: it stays `activating`, with its `error`, and is abandoned or activated again. The put-back is written down before it begins, so one that stopped part way is never carried on from: it is finished when the abandon is asked again, or when the machine starts, before it listens (`TestAPutBackThatFailsIsFinished`, `TestAStartEndsAPutBackStoppedAtAnyStep`). A device that starts logged out finishes it at the log-in, before anything runs as the identity (`TestALogInEndsAPutBackStoppedAtAnyStep`). Until it is finished the device signs nothing as the identity it holds. Of its management routes only these answer: its health, the local owner's proof, and the recovery's and the restore's own but for those of an owner's device; for a recovery by the recovery phrase also the lock's, which identity it holds, the removal of a front end's record, and a reset. One that fails keeps nobody out of a device a log-in opens, and the log-in says why (`TestALogInWhosePutBackFailsSaysWhyAndSignsNothing`). What runs in the background waits for it too (`TestTheBackgroundWorkWaitsForAPutBack`). Every refusal names what ends the put-back: asking again, a cancel where the device holds something the restore did not write (`TestAPutBackThatIsRefusedIsEndedByACancel`), or a reset of the device where a copy that was kept, or the record of them, was found missing or damaged, and only then. The reset puts back what can still be put back and ends the rest (`TestAResetEndsAPutBackThatCanNeverBeFinished`). It gives up a kept file only where its copy was read and is damaged, or is missing, and what was beside a database with the database; the identity database is cleared, as by every reset, and is not put back. Where a copy cannot be read or put back now the reset is asked again, and the session and what was kept stay (`TestAResetWaitsForACopyThatCannotBeRead`, `TestAResetKeepsTheRootSeedThatIsNotBackYet`). The root seed in use may be unreadable: the copy of the one the device had takes its place (`TestAResetGoesOnWhereTheRootSeedInUseCannotBeRead`), the unreadable one is set aside and not written over (`TestAResetSetsASeedAsideThatItCannotRead`), and the refusals name the reset beside asking again. The copy goes only once the seed in use is shown to be a root seed: the one the device had, the one the restore wrote, or one that makes a key of the identity held, at that key's place in its log. That it opens does not show it, since any bytes long enough are read as a seed from before the envelope. Where it is none of these and no identity stays, the copy takes its place, also where that was put back before, and at a cancel too, and what was in use is set aside unless it is damaged. With no sound copy it stays (`TestNoSeedIsLostAndAWayWorksWhateverIsLeftOfTheSeedInUse`, `TestWhichRootSeedIsShownToBeOne`). A machine makes itself no root seed meanwhile, also where the session of the recovery cannot be read (`TestAStartPutsAMachinesOwnSeedBackAfterTheSecretChanged`). A copy that cannot be looked for now is not taken for lost (`TestACopyThatCannotBeLookedForIsNotLost`). A root seed is damaged only by what is in its file: not where another version of the Identity Agent stored it, which the answer says (`TestASeedAnotherVersionStoredIsNotDamaged`), not while a change of the secret is unfinished (`TestAChangeOfTheSecretThatFailedIsNoDamage`), and not where the device's hardware refuses it. A start and an abandon then ask again, and name the reset beside it; a cancel and a reset go on. Where either ends a put-back and the root seed the device had is not in use, its copy stays, whether the hardware refuses it, it is damaged, or another seed came since (`TestADamagedCopyStaysWhereNothingSoundIsInUse`, `TestTheEarlierSeedStaysBesideOneThatCameSince`). It is in use again from a later start or log-in at which it opens and nothing sound is in use, beside an identity only where it makes that identity's key (`TestASeedTheHardwareRefusesIsStillThereAfterTheWayOut`), and a recovery that finishes removes it once a sound seed of its identity is in use, which the copy may be itself where the recovery wrote the same one (`TestAFinishLeavesASoundRootSeedInUse`, `TestAFinishPutsOnlyTheRecoverysOwnSeedInUse`), also after a stop half way (`TestAFinishThatStoppedHalfWayGoesOn`). A kept folder that may not be read or written stays whole and holds up no finish (`TestAFinishDoesNotWaitForAFolder`). One rule decides which seed is put in use and which goes (`one_rule_for_every_root_seed.go`), for a start, a log-in, an abandon, a cancel, a reset and a recovery that finishes. A seed goes only where it is shown not to be needed, and what is out of use is set aside first. Beside an identity that stays, a seed that does not make its key is never put in use (`TestACancelLeavesTheSeedOfALaterIdentityInUse`, `TestNoSeedIsLostWhateverTheHardwareRefuses`), and a cancel waits for no seed that cannot be read (`TestACancelBesideAnotherIdentityWaitsForNoSeed`). A folder of kept seeds that cannot be read is not taken for an empty one, and a change of the secret is then refused before it begins, naming the folder (`TestTheSecretIsNotChangedWhileAFolderOfSeedsCannotBeRead`). Where the record of what the restore replaced is damaged and the device holds neither its identity nor its root seed, what is not back yet is told from the copies and put back, the activity log among it (`TestAStartPutsBackWhatIsNotBackYetWithoutItsRecord`). A root seed in use that is damaged, with no copy to take its place, is removed, and one the hardware refuses is left beside the copy (`TestASeedInUseThatCannotBeReadIsNotLostWithADamagedCopy`), so the device takes a recovery after the reset (`TestAResetLeavesNoDamagedRootSeed`). Whichever of these is damaged, missing or unreadable, no sound root seed goes unasked, one way out works, and the answers name it (`TestNoSeedIsLostAndAWayWorksWhateverIsDamaged` and the three beside it). The exception is a root seed in use that never can be read, with no sound copy: a reset waits for it, and the answers say that otherwise only removing the data by hand ends it (`TestWhereNothingEndsAPutBackTheAnswersSayIt`). Until then, too, no other restore is activated or abandoned (`TestARecoveryThatCannotFinishIsToldWhatIsOpen`). What is back leaves the record at once, so finishing puts back only what is missing and keeps what was written since (`TestAPutBackAskedAgainPutsBackOnlyWhatIsMissing`). An owner's signature of the recovery rotation and a put-back are one at a time: a restore that is being put back takes none, and one whose owner signed as the wait for them ended is carried on (`TestARestoreItsOwnerSignedAsTheWaitEndedGoesLive`). An entry of the restored identity's own key log and a put-back are one at a time too: one saved first makes the abandon refused, and none is saved while a put-back runs or is unfinished (`TestAWithdrawalBeingSavedIsNotTakenByAnAbandon`). A put-back replaces every other key log without looking at it, so while a restore may still be put back this device adds no entry of its own to one, except a relay enrolment that the same root seed makes again (`TestNoEntryOfAnotherLogIsWrittenWhileARecoveryMayBePutBack`). A machine acting for the owner may not abandon a restore: that is closed to controllers (ADR-050). This is allowed only where the machine held no identity before the restore began; a root seed it held then is put back with the rest. A put-back takes away only what its own restore wrote: the restore records the identifier, a fingerprint of the root seed it wrote and of the one that was here, and the tip of the key log. Where the machine holds an identity not shown to be the one it wrote, or a root seed that came since, nothing is put back and nothing is changed. While one restore has begun and may still be put back, no other begins, no root seed is taken and no identity is founded; one that finishes ends every other (`TestNothingElseBringsAnIdentityWhileARecoveryIsUnderWay`). A restore that has begun is gone on with whatever else is held, so two never wait for each other (`TestTwoRecoveriesThatHaveBegunBothEnd`). Abandoning is allowed only until the recovery rotation is made: from then on a witness may hold that rotation, and only this machine sends it to the others, so the restore is kept and finished (`TestARecoveryIsNotAbandonedOnceItsRotationIsMade`). An abandon says why where the witnesses' answers do not allow it (`TestARecoveryWaitingForReceiptsSaysThatItCanDoNeither`).
- **The rotation follows the witnessed tip.** Where the Identity Agent holds the restored identity's key, as one with owners always does, it then makes the recovery rotation itself from that tip (ADR-061 Amendment 2). The recovery counts as done only once the witnesses the log names hold the rotation with receipts to its threshold. Until then it waits, saying why. An activation is written down before the import and at each stage it reaches. One that waits or stops resumes from there and never imports the archive again. Once the import has begun it is cancelled only where it cannot be put back and the machine holds no identity, another one, or this one with a rotation made since; whoever may abandon it may do that, and nothing else is removed. So no restored identity is left live without its recovery rotation. It is never forgotten as abandoned. The owners' way back into an encrypted volume is given only when the restore finishes. An identity that names no witnesses is told its rotation is held on this machine only. Where the front end that signs for the identity holds the key, the restore finishes without a rotation here, and that front end makes any rotation through prepare and commit.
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
- **Keyed on the index, so the phrase alone finds it** (replaced by Amendment 11: an owner identity is made from random bytes, carried in each sealed slot, and nothing is searched). An owner identity's identifier also depends on the witnesses chosen when it was minted, so a seed cannot give it back; the index it can. Owner identities are minted from a pool whose base index is **2000001**, one index each, never reused, and that base is part of the contract. A restore from the phrase tries the phrase's own key, then the key at every index from 2000001 to 2001024 against every sealed slot. The bound, **1024 indexes**, is far past what one person mints (one per Identity Agent owned, and a fresh one after a founding is given up, a duplicitous owner log or a break-glass replacement), and searching all of it costs about a thousand derivations per sealed slot. A device mints no owner identity and derives no key past it, and a restore refuses an archive with more than 64 sealed slots before it searches, since each slot costs the whole range, so nothing is sealed that a restore cannot find.
- **The search reveals nothing about which index opened.** It runs to the bound whether or not a key has already opened a slot, and returns only the opened key. A restore that finds no key says that neither the phrase's own key nor an owner key in the searched range opens a slot, never that the phrase is wrong: it cannot tell those apart.
- **An Identity Agent with no owners is unchanged.** It still seals to, and is opened with, the seed's own key.
- **An Identity Agent sealed the old way.** An Identity Agent founded before this amendment seals to its owner's own key, and nothing tells that key from any other, so it is not detected. A restore tries the phrase's own key first, so such an archive still opens, and a machine restored from it records the key that opened it and goes on sealing to its owner's own key. The remedy is to found that Identity Agent again, which gives it the key of a fresh owner identity.

Where Amendment 4 records "the restoring owner's key", it is the key this search found. A check that a restore key is none of the Identity Agent's own (`IsOwnBackupSealKey`) counts every owner key in the searched range as its own. The committed vectors were in `identity-agent-core/backup/testdata/seal-owner-vectors.json`, and `identity-agent-core/contracts/founding/founding-exchange.md` stated the key for another implementation (both withdrawn by Amendment 11, with the search).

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
expiry, and the URL at which it is reached (its origin, then any path it is served under, ADR-034
Amendment 4), together with a fresh nonce from the owner's device.
The owner's device checks the report before it asks anybody anything about M or opens any slot: the
binding, debugging off, launch settings on the device's list (the whole launch policy, and no
migration agent named), an accepted measurement, a firmware level at or above a minimum, and last the
AMD signature chain, which is the only step that goes to the network, as at founding. The minimum
firmware level travels in the same signed measurement list the device already trusts (ADR-076,
ADR-078), so the publisher raises it by issuing the next list. A production build never accepts a
development attestation. The same check, in the same order, serves founding. The device must reach
the machine itself to ask for the report with its nonce; a device that cannot reach the machine
cannot restore.

**What the owner identity signs.** One approval, by the keys X's own log puts in force and to X's
threshold, naming every value that decides the outcome: the purpose, the exchange, its expiry, the
machine's URL (ADR-034 Amendment 4), restore key, backup signing key and measurement, the device's attestation nonce,
M, the archive's header and ciphertext digests and its place in M's log, X, the tip of M's log the
device read from M's witnesses, and the sealed key's digest. The contract says which of these the
machine supplies itself and which it takes from the approval and then checks. Approvals travel as a
list; today the machine refuses any list that is not exactly one.

**What the person is shown.** Whether this is a restore that goes live or a check that wipes; which
identity, by the name the device holds; the archive's date and age, whether M changed after it, and
whether the device has seen a newer archive of M; where the machine is (its URL) and that its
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
on accepted firmware, and is reached at the URL the person is shown. It cannot tell one genuine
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
vouches for the key it is sealed to, for one archive, one exchange and one machine URL, and only after the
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
    published until it is published again; the owner's device follows the machine URL it approved.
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
    by the owners through prepare and commit, as the ceremony that added them was. *Closed by
    Amendment 12* (decisions 4 and 9): an organisation's recovery rotation is signed by its owners,
    and `more_than_one_key` is no longer given for an organisation's shape.
19. **A finished restore whose machine no longer holds what live announces stays `restoring`.**
    Where the machine does not hold the identity, its key, or the rotation from the approved tip once
    nothing is left to put back, it answers as nobody and is neither live nor refused, and only
    erasing its store frees it. *Known fix, not built:* keep the import's record until the exchange
    ends, so such a machine can still be put back.

The contract, `identity-agent-core/contracts/recovery/recovery-exchange.md`, states the codes.

## Amendment 9, 2026-12-01: a root device whose seed is its own

### Context

The Decision says: "a root device reads its own wrapped seed from disk. Both derive the same key the
phrase would have derived." That holds only where the seed on disk is the one the phrase produces. An
Identity Agent started with a relay named enrols at once, and makes a root seed of its own to enrol
with. A device founded after that, when the seed the phrase produces was refused as a different seed,
kept the seed it had made: its identity's keys came from the phrase and its root seed did not. Every
backup it wrote was locked under a key the phrase does not derive, reopened with that same seed, and
recorded as verified.

### Decision

- **A seed the device made for itself gives way to the one the phrase produces**, on the seed route,
  while nothing depends on it: no identity, no owner, no founding, restore or recovery under way, no
  claim expected, nothing in the credential vault, no messaging keys prepared, no sign-in
  relationship, no asset, no backup written, no public address at a relay, and no key made from it
  but its relay enrolments. Those are given up, however many there were, and made again from the new
  seed. The credential vault's key held in memory is forgotten with the seed, as it is when a restore
  writes a seed. Any other stored seed is refused as before (`docs/key-management.md`).
- **Nothing is made from a seed while it is being replaced.** Whatever reads the root seed and then
  records a key made from it (a pairwise identifier, a relay enrolment, the witnessing key, the log
  signer) holds the seed in use while it does, and the replacement waits for it. A pairwise mint, and
  so a relay enrolment, lets the seed go only to ask witnesses, and makes nothing if the seed changed
  meanwhile.
- **The witnessing key is made once the Identity Agent has an identity.**
- **A root device reads its own wrapped seed from disk, and that seed is the phrase's only where it is
  recorded as from a phrase.** Where a device has no owner, no key to seal to, and a seed not so
  recorded, an archive it locks under that stored seed is written, is not recorded as verified, and
  the export reply and backup status carry `opens_only_on_this_device` with the reason. An archive
  locked under a seed or a phrase the request gave is not said to open only there. A run recorded as
  verified by this device's key before this is shown as not verified; the record itself is left as
  written.
- **A front end stops where the seed is not taken.** The client library's handoff reports any answer
  but a success as an error with the core's reason, and a front end does not found after one. The
  client library's recovery from the phrase and the witnesses alone (ADR-061 section 10) hands the
  seed over the same way before it installs the log, and stops the same way.
- A machine with owners is unchanged: it seals to its owners and is verified at creation (the
  amendment of 2026-11-30 on an owned machine).

### Limits

- An identity founded while its device kept a seed of its own keeps that seed. Its backups open only
  on that device. *A fix is known and not built:* handing such a device the phrase's seed, once the
  phrase is shown to derive the identity's key, and making again what the old seed made.
- A device that made anything else from its own seed before it was handed the phrase's (an offer to
  be claimed, a pairing begun) keeps that seed and refuses the phrase's. *Accepted by design:*
  somebody may hold what was made. The device is reset to found a person's identity on it.
- A relay that cannot be reached when the seed is replaced keeps the old address reserved for an
  enrolment that no longer exists. *Accepted by design:* nobody was given that address.
- The old enrolment's inception stays with the relay and any witness it was sent to, and its event
  stays in this device's store. *Accepted by design:* its key no longer exists, and nothing ties it
  to the identity founded afterwards.
- Two cores running on one data directory are not ordered by the locks above. *A fix is known and
  not built:* a lock on the data directory, taken at start.
- A device stopped between storing the seed and recording where it came from says its backups open
  only there until the same seed is handed to it again, which finishes the replacement. *Accepted by
  design:* of the two ways to be wrong it is the one that loses nothing.
- A device whose seed is the phrase's and whose record of that is missing (a seed stored before
  where it came from was recorded) is told its backups open only there, though the phrase opens
  them. *A fix is known and not built:* reading who the seed's envelope says holds it, where the
  record beside it is missing.

### Consequences

A device's backup status no longer calls verified what only that device can open. A person founding on
a device whose core had already started is recovered by their words and a copy of the backup.

## Amendment 10, 2026-12-01: where a root seed may come from, and where an identity may be recorded

### Context

Amendment 9 let the seed a recovery phrase produces take the place of a seed a device had made for
itself, while nothing depended on the made seed. Deciding that nothing depends on a seed means
listing everything a seed can make, today and in every later change.

This amendment takes the other way. A person's device never makes a seed, so there is none to
replace. An identity is recorded, and its key log kept, only where the stored seed derives its key,
whichever route the identity arrives by.

### What this supersedes

- **Amendment 9, Decision, first bullet** ("A seed the device made for itself gives way to the one
  the phrase produces…"). A person's device makes no seed, so none gives way. The code that
  replaced one at the handover is removed.
- **Amendment 9, Decision, second bullet** ("Nothing is made from a seed while it is being
  replaced…"). A person's seed is never replaced. The one replacement left is act 3 below, on a
  machine that holds no identity, and it sets aside what the old seed made in the same act.
- **Amendment 9, Decision, fourth bullet** (an archive locked under a seed not recorded as from a
  phrase is written and marked `opens_only_on_this_device`). Such an archive is not written. The
  status value is removed.
- **Amendment 9, Decision, sixth bullet**, in part. A machine with owners still seals to its
  owners, and its archive is still checked at creation. "Verified at creation" no longer stands:
  status does not call that check verified (decision 6 below).
- **Amendment 9, Limits**: the first, second, third, fourth, sixth and seventh. Each is restated
  under "Limits" below as it now stands, or said there to be closed. The fifth (two cores on one
  data directory) stands.
- **The amendment of 2026-11-30 on an owned machine**: "An Identity Agent with no owner seals with
  its own seed, as before." It now does so only where it is a person's device whose seed makes its
  identity's key. That amendment's check at creation still runs, and status no longer calls its
  result verified.
- **The Decision**: "a root device reads its own wrapped seed from disk. Both derive the same key
  the phrase would have derived." On a person's device this now holds by a check, stated below. A
  machine's own seed is 64 random bytes, and no phrase makes it.

Amendment 9's third and fifth bullets stand: the witnessing key is made once the Identity Agent
has an identity, and a front end stops where the seed is not taken.

### Decision

**1. The core is told what kind of device it runs on, before it starts.** The core is the same code
on a phone, on a machine its owner rents and beside a front end for an Identity Agent kept
elsewhere, and it cannot tell which it is.

| Kind | Declared by | What it may do |
|---|---|---|
| A person's device | The phone entry point declares it itself. A desktop front end sets `IDENTITY_AGENT_DEVICE_KIND=persons-device`. | Take act 1. It never makes a seed, and makes no key before its identity is recorded other than its founding's own. Its relay starts once its identity is recorded. It refuses the two routes that offer a machine to be owned. |
| A machine that waits to be owned | `IDENTITY_AGENT_DEVICE_KIND=machine`. | Act 2 at its first start, then act 3 if it is restored onto. It enrols at its relay and answers the offer routes before it has an identity. With its own seed it may instead take the place of an organisation's lost machine, where the organisation's owners list the key it offered (Amendment 12). It refuses act 1. |
| A front end only | `IDENTITY_AGENT_DEVICE_KIND=front-end`. It is also what a core is when nothing was declared and it holds nothing. | No seed, and no founding. It refuses the two offer routes too. |

A core that holds a root seed or an identity and was told no kind does not serve, and says the
kind is missing (`device_kind_not_declared`). A core declared a front end that holds either does
not serve (`device_kind_does_not_fit`). A value that is none of the three is refused, never taken
for no declaration. The kind says which acts are possible. It never makes one happen: a production
build still refuses a person's root seed on hardware that cannot protect it.

**2. A root seed reaches a device by one of three acts, and nothing else makes or replaces one.**

1. *A person's seed arrives*, on a person's device that holds none: by the handover route, or by a
   restore from the recovery words. The same seed again changes nothing. A different seed already
   stored is refused (`a_different_root_seed_is_established`), whoever made it.
2. *A machine that waits to be owned starts for the first time* and makes its own seed.
3. *A restore replaces that machine's own seed* with the seed of the identity being restored, while
   the machine holds no identity. Before the new seed is stored the machine sets aside everything
   the old seed made: its relay enrolment, the identifiers it minted, its offer to be owned, and
   the credential vault it sealed. A machine being founded is refused a restore, so no founding
   under way is ever ended by one. The old relay address is given back to the
   relay only once the restore is live. A restore that is put back takes it all up again, with
   the old seed. A machine whose process ends part-way settles this when it next starts.

Everything else reads the seed and answers `no_root_seed` where there is none. A test fails the
build if anything but the three acts writes a root seed.

**3. An identity is first recorded only where the stored seed makes its key.** The store has one
way to write a first identity record, and it takes a proof that one function makes. The function
is given the stored seed, the identity's key log and the kind of device, and accepts two cases:

- *The seed makes the key in force.* The seed derives, at the identity's place and through its
  founding salt where it has one, the key the log's newest establishment event names, and that
  event commits to the key the seed derives next.
- *The keys were handed to the owners, and the log proves it.* Only on a machine that waits to be
  owned, and only inside a restore an owner approved (Amendment 6), which gives the check its
  evidence. Four things must hold. (a) The log is the one the identity's witnesses hold, whole,
  and every establishment event carries its witnesses' receipts to its threshold: a log cut short
  before a later change fails here. (b) The seed made every key of the identity from its founding
  to the key in force immediately before the hand-over, and the hand-over is the very next
  establishment event, is signed by the key the seed derives next, and commits to none of the
  seed's keys. (c) Every event after it is signed by the keys the one before committed to. (d) The
  owner who approved the restore is named an owner by the log's newest establishment event, and
  that owner's own log anchors it (ADR-087 decision 3). "The log holds a rotation to keys this
  seed does not make" is not enough: that is true of every identity that is not this machine's.
  Nor is the log alone: the hand-over is signed by the key the seed derives next, which whoever
  holds a backup holds, so (b) and (c) pass for a hand-over they make to keys of their own. Only
  (a) and (d) stop it. No route gives the check that evidence today, so this case is refused on
  every route (see "Limits").

Every route an identity arrives by writes through it: a founding the front end signs, a founding
the core signs, a machine founded by an exchange, a restore (including the identity row a restored
database carries, which is copied through the same function or not at all), and a log installed
from the witnesses. A refusal carries `seed_does_not_make_this_key` and saves nothing. Any other
write only updates the record that is there and cannot change its identifier, and a restore that
is put back removes the record it wrote. A test fails the build if any other code writes the
identity table.

On a person's device the first case is held to what decision 4 holds every later event to: the
newest establishment event names only keys the seed derives and commits only to the key the seed
derives next. A key beside the seed's is taken only on a machine, whose owners are brought in
alongside its own key.

In the same write as the first record, the key log stored for the identity is made the log the
proof checked. Rows of an identity can be stored before it is recorded: a restore copies its
archive's rows, or saves its events, before the record. A row the proof did not check is removed,
not refused: nothing on the device depended on it, since the identity was not yet held, and a
refusal would let whoever stored it first stop the person's restore on that device. A checked
event keeps only the signatures checked. A checked event that is not stored refuses the record.
Once the merge of an archive's database has recorded the identity, the restore saves none of the
events the archive carries in its own key log section over the log the proof checked.

The restore's own early check refuses each case it used to pass unchecked: an archive whose
payload names no identity while its database holds one, an identity with no key, an identity with
no key events. `POST /api/store/identity`, which saved a record straight from its request body,
and the client library's `storeIdentity` are removed.

**4. On a person's device every later establishment event is checked the same way, where it is
saved.** An establishment event is added to the identity's key log only if the stored seed derives
every key it names and the key it commits to (`seed_does_not_make_this_key`). The check is made in
the one place events are saved, so it holds for every route: an event the front end signed and
committed, a rotation the core builds by name, a recovery's rotation, an event stored as given,
and a log taken from the witnesses. A test fails the build if anything else writes the key log
table. The route that stores an event as given refuses an establishment event of any identifier
but the one the device holds (`not_the_identity_held`), read from the event's bytes: on a device
that holds none, any identity's could become the one it holds.

The identity record then follows its stored log, with no exception. Where its keys are derived
never changes. The key moves only to one the newest establishment event names, and the commitment
only to one that event commits to, or to none only where it commits to none. Where no log of the
identity is stored, neither moves, nor the generation. The generation never goes back, and never
past the establishment events the log holds. A record whose keys were handed to its owners is not
taken back. Which of the seed's keys the generation names is not checked where the record is
saved, since the store holds no seed: a wrong one names no key the log does not already hold, and
only stops the device signing. In a test binary only, an identity a test made up has no log, and
is not held to one.

A database is put back only from a snapshot that holds no identity, the only snapshot a restore
that is abandoned takes.

A restore onto a device that already holds the identity (a restore in place) takes neither its
record nor its key log from the archive: what the device holds stands. A device that holds an
identity is refused a restore of any other, whatever seed the archive carries
(`another_identity_is_held`).

**5. Moving an identity to a new recovery phrase is not offered.** The move (ADR-061 section 10)
finishes without changing the seed the core stores. The client library answers "not offered", and
decision 4 refuses the rotation that would begin it.

**6. What a backup status may say depends on the kind of device.**

- *A person's device* says "verified" when the archive just written reopens and matches, the
  stored seed makes the identity's key, and the seed is recorded as a 24-word phrase's. That record
  is written in four ways and no other: act 1 stores the seed (handed over, or stored by a
  restore); a restore opened with the 24 words that make the stored seed finds it stored already;
  those words are given to the device to hold; or the device already holds them when its core
  starts. The handover trusts the front end that hands the seed over (see "Limits"), and the
  others take the seed from 24 words or check 24 words against it. A backup does not carry the
  record, and a restore refuses to write it from an archive, as it refuses the seed's file. A
  fresh device with the words then opens that archive.
- *An Identity Agent with owners* cannot open its own backups, and never says it did. Its status
  is "written, not yet opened by an owner" until an owner's device has opened one, and "verified
  by an owner", with the date, from then.
- *Anything else* never says "verified".

Apart from that record of a 24-word phrase, the status never depends on where the seed came from.
A run an earlier build recorded as verified is shown as these rules have it. The record itself is
left as written.

**7. No backup that only its writer could open.** An Identity Agent that has an identity, has no
owner to seal to, and is not a person's device whose seed makes its identity's key writes no
archive. Export and a scheduled run answer `nothing_else_could_open_it`, and status says "not
backed up" with that reason. Two cases reach it: a machine that founded itself with no owner, and
a person's device whose stored seed does not make its identity's key.

A person's device whose seed makes its identity's key, and is recorded only as a phrase's, writes
no archive either. That is what an earlier version recorded, when a recovery phrase could be 12
words, and this version opens an archive with 24 words only. Export and a scheduled run answer
`words_from_an_earlier_version`, and status says "not backed up" with that reason, until the 24
words that make the seed are held on the device once. A device that already holds them when this
version's core starts is settled then, and goes on backing up.

**8. The words are checked where the core can check them.** A phrase is checked against BIP39's
word list and checksum before anything is derived from it, in the client library and in the core,
and words that fail are answered `not_a_recovery_phrase`. **A recovery phrase is 24 words**
wherever one is made, held, handed over or read, and any other count is answered by that same
code, twelve words whose checksum matches included (ADR-061 Amendment 4). A backup never carries
the words a device holds. While the core holds its person's words, it refuses a root seed those words do not make
(`the_words_held_do_not_make_this_seed`), whether the seed comes by the handover or by a restore,
and a person's device that holds a seed refuses to hold words that do not make it. Each check and
the store that follows it run under one lock, so a seed and words sent at once are compared one
after the other. A founding on a person's device is refused by the same code where the words held
do not make the stored seed. The handover takes exactly the 64 bytes a phrase makes.

The route that founds a new root beside an old one stays switched off. It does not write through
decision 3, so with the store as it now is it cannot record its new root even switched on.

### Limits

Each says which kind it is.

- **A person's device whose stored seed does not make its identity's key keeps that seed.** It
  writes no backup (decision 7), cannot be recovered from its words, and cannot rotate its key
  (decision 4). *Accepted by design:* it is founded again. Its relationships keep working until
  then.
- **A person's device that holds a seed and no identity refuses any other seed.** *Accepted by
  design:* the device's Identity Agent data is reset, and it then founds on the seed handed over.
- **A person's device whose seed an earlier version was handed is not backed up until the 24 words
  that make its seed are held there once** (decision 7). The seed does not show how many words made
  it. *Accepted by design:* holding the words once settles it, and a device whose core already
  holds them is settled when it starts. Where the words are 12, nothing this version writes opens
  with them, and no backup is written. *Accepted by design:* the identity is founded again on 24
  words (ADR-061 Amendment 4).
- **The record that a seed handed over is a 24-word phrase's trusts the front end that handed it
  over,** as the handover itself does. *Accepted by design:* a front end a person runs acts as that
  person, and this version's front end derives a seed from 24 words only.
- **Moving an identity to a new phrase is not offered** (decision 5), so a person whose words
  somebody else has learned cannot end that by a move. *A fix is known and not built:* the move
  redesigned so that the stored seed is replaced as a fourth act and every relationship is
  re-keyed.
- **The core holds its person's words until they are confirmed written down, the front end reads
  them back for each signature, a recovery sends them to the core three times, and an export can
  take them** (`docs/key-management.md`). *A fix is known and not built:* recovery and export take
  the 64-byte seed, and the hold is removed.
- **The check of the words against the seed (decision 8) compares two things the same front end
  sent.** It catches a mistake, and not a front end that means to deceive. *Accepted by design:* a
  front end a person runs acts as that person.
- **An identity whose machine handed its keys to its owners is not restored onto a new machine by
  any route.** The second case of decision 3 is accepted only with the evidence of a restore an
  owner approved, and that restore refuses such an identity before it writes anything: an archive
  made after the hand-over is not eligible (`archive_not_eligible`), and one made before it is
  refused when the machine reads the witnessed log, whose events beyond the archive move the keys
  from the ones the archive's seed makes to other keys (`keys_moved_since_this_backup`). An
  earlier form of this decision accepted such an identity on any restore onto a machine, on its
  log alone. *A fix is known and not built:* a restore in which the owners sign the rotation that
  names the new machine's key, which gives decision 3 its evidence.
- **A restored Identity Agent witnesses with the witnessing key it had before, and its log signer
  goes on signing with the key it had before.** Both are derived from the root seed the archive
  carries. A witness promises to receipt only the first event it sees at each place. What it saw
  first is in the identity database, which the archive carries, so a restored witness holds it only
  up to the moment the archive was made: an event it receipted after that it no longer holds, and
  it could receipt a conflicting one at the same place with the same key. Two restores of one
  archive would both witness, and both sign the log, as the same keys. *A fix is known and not
  built:* a restore draws new bytes for the witnessing key and the log signer, so the restored
  Identity Agent is a new witness, which anybody who named the old one replaces, and a new log
  signer whose first entry names the last entry of the old one it holds. Until then, a machine that
  witnesses for other identities is not to be restored from a backup: nothing in the code stops it.
- **An Identity Agent with owners learns that an owner's device opened one of its backups only
  when it is itself restored by that owner.** The machine that wrote a backup is not yet told when
  an owner opens one in a check, so its status stays "written, not yet opened by an owner". *A fix
  is known and not built:* the check run reports back to the machine that wrote the backup.
- **A relay that cannot be reached when a restore goes live, or a machine whose process ends at
  that moment, leaves the replaced seed's address reserved** at the relay for an enrolment that
  no longer exists. *Accepted by design:* only the machine that was replaced was given that
  address.
- **While a restore that replaced a machine's seed can still be put back, the old relay
  enrolment's key is kept on the machine,** under its hardware wrapper, apart from the root seed.
  *Accepted by design:* without it a restore that is put back could not use its address again, and
  the address could not be given back.
- **The replaced seed's relay enrolment stays known to the relay and to any witness its founding
  event was sent to, and that event stays in the machine's store.** *Accepted by design:* once
  the restore is live its key is deleted, and nothing ties it to the restored identity.
- **A device stopped between storing a seed and recording where it came from** was Amendment 9's
  sixth limit. *Closed:* the record is finished at the next start from what the seed's own
  envelope says, and no status depends on it.
- **A seed stored before its holder was recorded anywhere** was Amendment 9's seventh limit. On a
  person's device it is *closed:* no status depends on that record. On a machine such a seed is
  not taken for the machine's own, so that machine is not restored onto. *Accepted by design:*
  its Identity Agent data is reset first.
- **Two cores running on one data directory are not ordered against each other.** *A fix is known
  and not built:* a lock on the data directory, taken at start.
- **On a desktop the kind of device is an environment variable,** which a program running as the
  same user can set before the core starts. *Accepted by design:* that program is already inside
  what a desktop trusts, and a production desktop build holds no person's root seed whatever the
  kind. Declared `machine`, a core holds its identity's later establishment events to no seed
  (decision 4 is a person's device's rule), takes a founding that names a key beside its seed's,
  takes a log whose keys were handed to owners, and backs up only to owners' keys. It also makes a
  seed of its own at its first start and refuses the handover, so a person's seed reaches it only
  by a restore.
- **A restore writes an archive's files by their paths.** It refuses the root seed's file, the
  record of where the seed came from, and the recovery words' files by name, read as Windows reads
  one (case not told apart, a trailing dot or space dropped), and by the file system's own identity
  of the file and its folder, so another spelling of any of them is refused where it exists. *Not
  tested on Windows:* a short (8.3) name is refused by that identity, which this project runs on
  macOS and Linux only. *Accepted by design:* a short name of a folder or file that does not exist
  yet names nothing of the seed's.
- **The route that founds a new root beside an old one cannot finish.** *A fix is known and not
  built:* it writes its new root through decision 3.
- **Wrapping a seed under a Windows machine's hardware is not tested by this project.** *A fix is
  known and not built:* a run on a Windows machine with a TPM. A production desktop build holds no
  person's root seed, so this matters for a development build.

### Consequences

A person who founds on a device whose core had already started is recovered by their words and a
copy of the backup, on any fresh device started the same way. A device whose seed does not make
an identity's key says so at founding and stops. A backup status calls verified only what a fresh
device given the words, or an owner's device, opens.

Whoever starts a core that holds an identity must now declare its kind. A core updated without the
declaration does not start, and says what to set.

## Amendment 11, 2026-12-05: an owner's key is found from bytes in the archive, not by a search

### Context

Amendment 5 keyed an owner's sealing key on the derivation index of the owner identity, and had a
restore from the words try 1024 indexes against every sealed slot. An owner identity is now made
from 32 random bytes (ADR-089 Amendment 1), not at an index, so no search can find it.

### Decision

- **The key is made from the owner's root and the owner identity's bytes**: HKDF-SHA256 with the
  root as input, salt `identity-agent-backup-seal-salt-v1`, info `identity-agent-backup-seal-owner-v2`
  followed by the 32 bytes, used as an X25519 private key (the key derivation contract,
  `MachineOwnerSealKey`).
- **The machine writes the bytes in each sealed slot's header** (`owner_bytes_b64`). An archive with
  any such slot is `format_version` 2; one without (an Identity Agent with no owners) stays 1, and a
  reader of 1 meeting 2 says to update. The bytes are random and name nobody; they open
  nothing without that owner's root. The archive also carries them beside the keys it is sealed to
  (section `backup_seal_owner_bytes`), so a machine restored onto a fresh store writes them again.
- **A restore from the words makes one key per slot that carries bytes**, after the words' own key.
  Nothing is searched: a slot that carries no bytes is opened from the words only by their own key.
- **An owner's key comes with its bytes.** A machine being founded, and an organisation an owner
  joins, refuses an owner's seal key sent without the bytes of its owner identity: without them in
  each header, the owner's words alone could not open the machine's backups.
- **An owner's device checking a restore opens the archive as the words alone would**, from the
  header's bytes, and then requires them to be the bytes of the owner identity it holds for that
  machine. A header naming other bytes is refused with `header_names_other_owner_bytes`.
- **The disk's recovery record** is `identity-agent-owner-recovery-v2`: every entry, padding
  included, carries 32 bytes, its owner identity's or random ones. The `-v1` record is no longer
  written or recognised.
- **A key is recognised as this device's own** (`isOwnBackupSealKey`) from the owner identities the
  device holds, not from a range of indexes.

Amendment 5's search, its vectors and its key are withdrawn.

**State from before this amendment is not supported.** An archive, a disk recovery record or an
owner identity made under Amendment 5 is not read: no released adopter depends on one, so nothing is
kept for it. An Identity Agent founded before this amendment is founded again.

### Consequences

A restore from the words alone costs one derivation per sealed slot that carries bytes, and nothing
is searched.

## Amendment 12, 2026-12-07: an organisation's owners sign its restore

### Context

An organisation's owners, and they alone, change its keys (ADR-087 Amendment 6). Its machine's key
signs daily work and commits to no next key, and every establishment event lists the machine's key
first, then one key per owner, and commits only to the owners' next pairs. A restore ends in a
recovery rotation, so for an organisation that rotation is the owners' to sign. What follows
applies to an identity whose newest establishment event has that shape. Any other identity is
restored as before.

### Decision

**1. The recovery rotation.** It lists the restored machine's new key first, then each owner's key,
and names the owners again in the same order. Its next keys are the owners' pairs alone. The owner
who restores reveals the key their pair committed to and commits a new pair. Every other owner is
carried forward with the key and pair the log lists for them (ADR-087 Amendment 6). The machine
signs at index 0 with its new key, and the owner at their own place.

**2. An owner who meets the owners' threshold alone restores alone; otherwise several owners
restore together.** Where the approving owner meets the threshold alone, the recovery rotation is
made as decision 1 says. Where the threshold needs other owners as well, the approval names no owner
key, and the restore imports the archive as any restore by approval does. At the rotation step the
restored machine makes no rotation. It names its new key (made as decision 10 says), the
newest establishment event, and a ceremony, and answers them to the approving owner's device with
the key's attestation. That device checks the attestation was made beside the key the owner approved
and that the event is the newest the witnesses hold. It then signs, as the owner identity, an
opening that names the restore, the identifier, the event, the ceremony, the new machine key and its
attestation, and expires with the restore's own 24-hour bound (`role` `open_restore_ceremony`, in
the one form); past that, no machine or device relies on it. Only with that opening, signed by the
approving owner, does the machine open the ordinary owners' ceremony under the name the opening
gives, inviting every owner the log names (`not_the_approvers_opening` otherwise). Owners accept and
sign through the ceremony routes, and each owner who reveals a key binds it as in any ceremony.
Owners who take no part are carried forward. The machine signs last. The ceremony's terms carry the
opening, and every owner's device signs the new machine key only where the opening names that key,
that attestation, that ceremony and that organisation, and is signed by an owner the organisation's
log names: it checks the key against the approving owner's word, never the machine's alone. One
rotation per establishment event and abandoning an earlier one work as in every ceremony. The
restore waits for the ceremony within its own 24-hour bound; a restore that ends without it,
refused, expired or abandoned, abandons the ceremony
(`TestATwoOfThreeOrganisationIsRestoredByTwoOwnersApprovals`,
`TestARestoresCeremonyIsOpenedOnlyByTheApprovingOwner`,
`TestEveryOwnersDeviceChecksTheNewMachineKeyAgainstTheOpening`). An approval by an identity the
log does not name is refused `not_owned` and opens nothing
(`TestANonOwnersApprovalOfATwoOfThreeOrganisationRestoresNothing`), and nobody the log does not
name accepts an owner's invitation (`TestANonOwnerCannotAcceptARestoresCeremonyInvitation`).

**3. An organisation is restored only by its owners' approval.** A machine takes no restore by
anybody's recovery words: `POST /api/recovery/verify`, `POST /api/recovery/start` and
`POST /api/recovery/sessions/{id}/activate` answer 409 with `code`
`the_owners_approve_this_restore` on a machine, before they open anything, so no owner's words, and
no key they make, ever reach it (`TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake`). The
owner approves from their own device instead (decision 4), which keeps their key there. A person's
device, which is restored by its person's words, refuses the same way an archive that carries a
machine's own root seed, or whose key log names owners in any establishment event
(`TestARestoreIsRefusedOnAKindOfDeviceThatDoesNotTakeItsSeed`). Recovery words restore only their
own person's identity.

**4. A restore by an owner's approval.** The approval (Amendment 6) also names the owner's part of
the rotation: `owner_key`, the owner key of the generation the log committed to, and
`owner_next_digest` and `owner_next_post_quantum_digest`, the digests of the owner's next pair. All
three or none; a check run, which makes no rotation, carries none. A restore that goes live without
them, or whose `owner_key` does not open the digest the owner committed to, is refused
(`owner_key_not_committed`). After its checks and the import, the machine prepares the rotation,
signs it with its new key, holds it, and answers the state `awaiting_owners`:

- `GET /api/restore/exchanges/{id}/rotation?nonce=<fresh>` answers the rotation's bytes in an
  answer signed by the key the restore's offer was attested with, as every answer about the
  exchange is: `{"event_b64","exchange_id","machine_offer","nonce","role"}`, role
  `restore_rotation`. `machine_offer` is the machine's attestation of the new key beside that same
  attested key, so the hardware the owner approved is the hardware that vouches for the new key.
- `POST /api/restore/exchanges/{id}/rotation-signature` gives the machine the owner's signature at
  its place. The machine records the rotation only where that signature verifies under `owner_key`
  and opens the digest the owner committed to; otherwise it answers 422 `signature_invalid` and
  nothing changes.

The owner's device signs by itself while it follows the restore, or when next asked the outcome
(`POST /api/restore/device/outcome`, which answers `awaiting_owners`, with `waiting` while its
signature has not gone through). It signs only a rotation ADR-087 Amendment 6's rule 6 allows, made
from the tip of the log it reads from the witnesses, and only with an attestation of the new key
made beside the key the restore it approved was attested with. A rotation the owner's device has
not signed 24 hours after it was held ends the restore (`owner_did_not_sign`), and what it wrote is
put back. Until it is signed and receipted the machine answers as nobody, as Amendment 8 says.

**5. The machine's own recovery routes** do not make an organisation's recovery rotation:
`POST /api/recovery/sessions/{id}/rotation` answers 409 `owners_name_the_machines_key`.

**6. What the witnesses hold beyond the backup.** Every establishment event of an organisation names
its owners again (ADR-087 Amendment 6, rule 7). So Amendment 4's stop "where ownership changed after
the backup" refuses a restore only where an establishment event after the backup names other owners
than the backup's, or the same owners in another order (`ownership_changed`). One that lists no key
the archive's seed makes, signed by the owners, is the owners moving the keys away from that seed: a
change since the backup, refused as such, not duplicity.

**7. Where an identity is recorded (Amendment 10, decision 3) gains a third case.** On a machine, the
stored seed makes the key the newest establishment event lists first; that event gives that key
`"1"` and every other key `"0"`, written as the engine writes it; and it commits to none of the
keys the seed makes. That is an organisation's shape: the machine signs as the identity, and its
owners alone change its keys. A machine founded by the exchange, restored, or taking the place of a
lost machine is recorded through this case.

**8. A machine that waits to be owned may take a lost machine's place.** Where an organisation's
machine is lost with no backup, its owners' rotation names the key a waiting machine offered, and
that machine records the identity through decision 7 with its own seed (ADR-087 Amendment 6). It
takes no archive and keeps no data of the lost machine's.

**9. Amendment 8 is amended.** "Any single owner restores" now reads: an owner who meets the owners'
threshold alone restores (decision 2). A key state of several keys is refused
(`more_than_one_key`) only where it is not an organisation's shape.

**10. The restored machine's new key is one the machine it replaces cannot make.** The archive
brings the restored machine the root seed and the identity's key path, which the old machine holds
too, so a key made from them alone, at any generation, is one the old machine can also make. Then
the old machine, if it is still running, finds its own key in the recovery rotation and never stops
signing (ADR-087 Amendment 6, rule 10). So the restored machine makes 32 random bytes of its own,
a salt, the first time it names its new key, and makes that key, and every own key after it,
through that salt in place of the archive's, at the same index and the generation after the one
in force. The salt is held sealed under the machine's
gate until the restore is live, and is never carried in a backup; from the recovery rotation on,
the identity's record keeps it in place of the archive's salt, and that record is the only place
its salt and its generation change, together and by one. A restore that ends refused keeps the
salt, so that the same restore begun again takes a recovery rotation its witnesses already hold;
one that goes live drops the held copy. An owner may abandon a restore only before its recovery
rotation is made, and the held copy then goes; once the rotation is made, the abandon is refused
and the restore goes on to go live, since the witnesses may already hold a key only that salt
makes. This holds for an owner who restores alone and for the owners' ceremony alike
(`TestTheOldMachineStopsOnceTheOrganisationIsRestoredElsewhere`,
`TestATwoOfThreeOrganisationIsRestoredByTwoOwnersApprovals`,
`TestAnOwnerCannotAbandonARestoreOnceItsRotationIsPublished`).

The archive's seed still makes everything else the identity holds: its data, and its
relationships, the pairwise identifiers and the messaging keys (see Limits). The old machine
cannot read a later archive, because an owned machine's archive is sealed to its owners alone.

**11. An owner's device signs a new machine key only as somebody with standing proposed it.** A
rotation that lists a machine key other than the one in force is signed by an owner's device only
where the ceremony's terms show one of these (ADR-087 Amendment 6, rule 9): the machine key in
force signed the proposal of that key for this ceremony (a routine change of the machine's key;
that shows the signer holds the key in force, which an owner who can open the machine's backup
also does, a limit ADR-087 Amendment 6 states); the approving owner's opening of a restore names
it (decision 2); or an owner the log names signed the request for a replacement naming it, for
this ceremony and while it has not expired (decision 8). Anything else is refused
(`machine_key_not_proposed`), whatever the terms call the change, so leaving the opening out of a
restore's terms does not make it a routine change. The opening counts only until the restore's own
24-hour bound from when it was made (`expires_at`); past it, no machine opens a ceremony on it and
no device signs for it (`not_the_approvers_opening`).

### Limits

Each says which kind it is.

- **A restore by approval waits up to 24 hours for the owner's device,** with the identity imported
  and the machine answering as nobody. *Accepted by design:* it is bounded, and ends refused and put
  back.
- **The new machine key is the restored machine's to name.** The owner's device cannot check that
  the restored machine's salt makes it, only that sealed hardware running accepted code holds it
  and that the approving owner's opening names it. *Accepted by design:* the key must sign the
  rotation, and the attestation is made beside the key the owner approved.
- **The old machine still makes the restored identity's relationships.** The pairwise identifiers
  and the messaging keys come from the archive's seed (decision 10), so a machine that was replaced
  and still runs can still make them, and can make the same rotations of them: each pairwise
  identifier's next key comes from that seed too, so the two machines race, and whichever rotates
  first stands while the other's rotation is duplicity. *Not built yet:* move them to keys made
  through the restored machine's salt as well, rotating each relationship on to them as part of
  the restore, before it is live.
- **The restored machine's salt is kept in the identity's record, not sealed like the root seed.**
  It is held sealed only until the restore is live. *Not built yet:* seal it in the record
  as the root seed is sealed, so a copy of the database alone does not hold it.

### Consequences

An organisation's restore needs its owner, as every change of its keys does. A front end shows
`awaiting_owners` as waiting for the owner's device to sign, not as a failure.

## Amendment 13, 2026-12-08: a copy is made again when what only a backup brings back changes

### Context

A person's device keeps a complete copy of its identity on the device (`POST /api/backup/export`),
and the person saves that copy to another device of theirs. A fresh device given the recovery
words and the copy is the person again.

Most of what the copy holds can be had another way. The identity's keys come from the root seed,
which the recovery words make. Its key history comes from its witnesses, which a restore reads
(ADR-061 section 10). Some of it comes from nowhere else. An owner identity's key is made from 32
bytes drawn at random on the device (ADR-087 Amendment 5), and so is a contact's own identifier
(ADR-089 Amendment 1). Which Identity Agent an owner identity anchors, and whether it was given up,
is recorded on the device alone.

So how old a copy is in hours is not what matters most. A person founds an organisation in the
afternoon and loses their phone that evening. The copy made that morning restores their own
identity, and a device restored from it holds no record of the owner identity: it is not the
organisation's owner, and where the organisation has one owner, nobody is.

### Decision

**1. What only a backup brings back is named.** It is what was drawn at random or decided on this
device, is written nowhere else, and cannot be given again by the recovery words, by the witnesses
or by another party:

- each owner identity this device made: the bytes its key is made from, what kind of Identity Agent
  it was made to own, the Identity Agent it anchors, whether it was given up, whether its log is
  known to hold two events at one place, and each place of its log this device reserved;
- each Identity Agent this device checked is founded and anchored by one of its owner identities,
  with its standing and the key its backups are signed with. It is the last step of a founding or a
  claim: without it the owner identity is named and does not own;
- the one rotation of an organisation an owner identity signed from each establishment event
  (ADR-087). A device restored without it could sign a second;
- each contact's own identifier with this identity, and the bytes its key is made from;
- of the identity's own key path, what its witnessed log does not give: its index on the root seed,
  its founding salt (ADR-087 Amendment 1), and whether its keys were handed to its owners;
- the private key of each recovery share this Identity Agent agreed to hold for another identity;
- the drawn bytes each asset's key is made from (ADR-045);
- the messaging keys of its identifiers, and which sign-in relationships were forgotten;
- who may sign in to each asset: restored from a copy made before somebody was removed, they may
  again;
- on an Identity Agent with owners, the owners' keys its archives are sealed to (Amendment 5). An
  archive made before an owner was added cannot be opened by that owner.

The identity's identifier, key, next key digest and generation are in the marker too. A restore
reads them from the witnessed log, so they are not in the list. A copy is made again after a
rotation because a copy that holds the key in force opens with less work.

Whether a device holds any of it is asked apart, for a device with no copy and a copy with no marker
(decision 4). It does when it holds an owner identity, a rotation signed as one, a contact's own
identifier, a founding salt, a share held, an asset, or a key its archives are sealed to. Every
founded identity has an index and messaging keys, and one that holds nothing else is the one its
words and its witnesses restore: it is owed no copy for that alone.

**2. A marker names all of it, to the device that made it and to nobody else.** The marker is an
HMAC-SHA-256 over everything in decision 1, each value written after its length, under 32 random
bytes the device draws for this and keeps beside its copies. It is the same for as long as none of
it changes and another once any of it does. Software compares it for equality and reads it no other
way.

It is taken over secrets, because a change of the drawn bytes is what it has to see, so it is keyed.
The key is in no archive and is never sent. Without the key a marker tells nothing about what it was
taken over: no secret, not how many owner identities or contacts there are, and not whether two
devices hold the same, since two devices that hold the same give different markers. Two markers
from one device tell that something in decision 1 changed between them, or did not, and nothing
else. A device that loses the key draws another: every marker it gave is then not the marker now,
and it makes one more copy. The marker is given in status and nowhere else, to whoever may already
read status (the owner at the device, and a controller the owner granted), and is never written to
a log.

**3. Each copy on the device is recorded with the marker it was made under.** The marker is read
before the copy is made. A change that lands while the copy is being made then leaves a copy
recorded as older than it is, which costs one more copy. No copy is ever recorded as newer than it
is. The record is kept beside the copies, on the device, and is not carried in a backup.

**4. The newest copy on the device is behind when its marker is not the marker now.** A copy with
no marker recorded is behind when the device holds any of decision 1, as its last paragraph says. A
copy is owed when the newest is behind, or when there is none and the device holds any of it.

**5. The Identity Agent makes a new copy when one is owed, without being asked.** It compares:

- after anything is written to its store, whichever part of it wrote: a request, a message that
  came in, work in the background. The store tells of every write, so no write has to remember to;
- after a request that is not a read and was not refused, for what is kept in files;
- once when it starts;
- and every minute while it runs.

It waits two seconds with nothing further first, so the several steps of a founding lead to one
copy, and never longer than ten seconds after the first thing that asked, whatever arrives in the
meantime. A request that was refused asks for nothing. A request anybody may make, once served, asks
like any other: it can cause a comparison and never a copy, and can put one off no further than the
bound. It lists no routes and no tables that count as a change: the
comparison is a digest read, and a list is one more thing a new one could be left out of.

It writes the copy as the export route does, by the same function: complete, on the device only,
with the newest three kept, opened the same way. An archive is written under another name and
renamed, and put on the disk before the rename, so the file at a copy's name is whole or is not
there; and what a name held is forgotten
before the name is written again. It writes nothing where no backup is written at all
(`not_backed_up`), nothing before the identity is founded, and nothing while a founding is under
way, after which it compares again. Once the identity is locked it reads no seed and begins no
copy; the scheduled backup holds to the same. One copy is written at a time. After one that could
not be written, status goes on saying the copy is behind, and the next is tried ten minutes later
without anybody asking. A comparison that could not be made is made again in thirty seconds. A
device that stops between a change and its copy writes the copy when it next starts.

**6. Status says where the copy stands.** `GET /api/backup/status` gains two fields:

| Field | Meaning |
|---|---|
| `must_hold` | The marker now. |
| `copy_on_device_is_behind` | True when the copy `last_copy_on_device_at` speaks of was made under another marker. Absent when it was not. |

A status with no `must_hold` says nothing about any copy. A front end reads that as not known,
never as current.

**7. A front end hands over only a copy made for the handing over.** When a person saves a copy to
another device, the front end reads `must_hold`, asks for a new copy, hands that one over, and keeps
the marker beside its record of the saved copy. It says on screen that it is making the copy. Later
it tells the person whether the copy they saved still holds everything: it does while the marker it
was saved under is the marker now. A computer that carries an owner's copy for an organisation
(ADR-050 Amendment 1) keeps the marker the same way, and brings a new copy when the marker is
another. Nothing in this asks a person to read, type or compare anything.

**8. Nobody but the device takes part.** The device copies its own records for itself. No other
party is named, asked or relied on, so there is nothing for another party to prove. Who may ask for
a copy, and who may open one, are as they were.

The tests: `TestAPhoneLostAfterItFoundsAnOrganisationComesBackAsItsOwner` founds an organisation
through `POST /api/pairing/adopt` with a witness, waits for the copy nobody asked for, loses the
phone, and restores a fresh one from the newest copy and the words: the organisation's machine
verifies its signature as the owner.
`TestTheCopyFromBeforeAFoundingIsSaidToBeBehindAndDoesNotBringTheOwnerBack` shows what the rule
prevents: status says the earlier copy is behind, and a phone restored from it is refused as the
owner. `TestEachChangeOfWhatOnlyABackupBringsBackLeavesTheCopyBehind` makes one change of each kind
in decision 1 except the messaging keys' and assets' own code paths, which it stands in for by
writing the file; `TestACopyThatIsBehindIsWrittenAgainOnce` shows one copy is written for one
change. `TestTheStoreTellsOfEveryWriteAndOfNoRead` and
`TestAChangeMadeByWorkInTheBackgroundLeadsToACopy` show a change no request made leads to a copy, and
`TestAMessageThatComesInAndChangesWhatACopyMustHoldLeadsToACopy` sends a real message to the public
inbound route and has its handling make the change.
`TestTheCopyIsWrittenWithinItsBoundHoweverMuchArrives` asks for the comparison five times in every
quiet moment and still gets the copy; `TestARefusedRequestAsksForNoComparison` shows a refused
request neither asks nor puts off. `TestAPhoneStoppedBeforeTheNewCopyWasWrittenWritesItWhenItStartsAgain`
stops the phone between the founding and the copy.
`TestACopyThatCouldNotBeWrittenIsSaidToBeBehindAndIsTriedAgain` makes the copy fail, reads status,
and waits for the next try. `TestAnArchiveCutShortIsNotACopy` leaves half an archive.
`TestNoCopyIsBegunOnceTheIdentityIsLocked` ends the work before the seed is read.
`TestTheCopyWrittenWithoutBeingAskedIsTheCopyTheRouteWrites` compares the two copies' headers.
`TestAMarkerTellsNothingOffTheDevice` gives two devices the same to hold and reads two markers.

### Limits

Each says which kind it is.

- **A device left with only a copy from before it became an owner is still not the owner.** This
  amendment keeps a person from being left with such a copy. It does not help one who already is:
  the phone was lost before the new copy left it, or the only copy saved elsewhere is an older one.
  *Not built yet:* the owner bytes are kept by the Identity Agent that is owned and written in the
  clear header of its backups (Amendment 11), so a device that holds the root seed can be given
  them, make the owner identity again, and check that the organisation's witnessed log names it.
- **The new copy is on the device, and a lost device takes it too.** Only a copy that has left the
  device survives its loss, and a person's device sends one nowhere unless its person saves it or
  has set a destination. The front end says when the copy saved elsewhere is behind. *Not built
  yet:* a destination a person's device sends to without being asked, set up when the identity is.
- **The copy is made while the Identity Agent runs.** On a phone the Identity Agent stops when the
  person closes it. A change made moments before is copied when it next starts.
  *Accepted by design:* the first comparison is made at every start, and until then status says the
  copy is behind.
- **Everything else is as old as the newest copy.** Credentials received, messages and a contact's
  details are not in decision 1: each can be given again by whoever gave it. A copy is still made
  when one is a day old (Amendment 15, decision 5). *Accepted by design.*
- **A copy saved elsewhere before its marker was kept cannot be told from one that is behind.** A
  front end says it may not hold everything, and offers to save a new one. *Accepted by design:* it
  errs towards one more copy.
- **"Not behind" speaks of the marker, not of the file.** A copy is recorded with the marker it was
  made under. Nothing reads the archive back to see that it still opens: a file damaged on the
  device after it was written is still said to be current. *Not built yet:* the device opens its
  newest copy's header and checks its digest when it compares.
- **A copy made before an owner was removed can still be opened by that owner.** The device makes a
  new copy when the owners' keys change, and cannot take back the ones already made, on the device
  or wherever they were saved. *Accepted by design:* an archive is a file, and a file that has left
  cannot be recalled.
- **What an older copy brings back is what was decided when it was made.** A decision made on the
  device after the copy is not in it, and a device restored from that copy does not know of it.
  For what decision 1 names, the newest copy on the device is made again at once; nothing stops an
  older copy being the one restored. *No fix is known yet* for a person who restores from an older
  copy when a newer one exists.
- **A decision that is not in decision 1 waits for the daily copy.** The owner's allow and deny
  rules in the activity record, and the gate a person chose for their recovery, are decided on the
  device and are not in the marker. A change to one alone leaves the copy on the device without it
  until the next daily copy, and status does not say so. *Not built yet:* each is added to decision
  1 once it is shown not to change in ordinary running.
- **What an add-on keeps is not in the marker.** The marker is taken over what the core keeps. An
  add-on's own files and databases are carried in every copy, and a change to them alone waits for
  the daily copy. *Not built yet:* a way for an add-on to name what only a backup brings back of its
  own.

### Consequences

A front end does not decide when a copy is needed after a change: it shows what status says. A
person who has just become an owner sees that the copy they saved elsewhere is behind, and is
offered one that is not.

## Amendment 14, 2026-12-11: every archive is signed by its identity, and a restore checks nothing else about who wrote it

### Context

Sealing an archive to somebody proves it was encrypted to them. It says nothing of who encrypted
it, and sealing needs only a public key. So anybody can write an archive addressed to a person or
to an owner, and it opens. A restore then writes what the archive carries into an Identity Agent:
its database, its files, its contacts and its credentials. An archive somebody else wrote is their
content in somebody's Identity Agent, and the realistic route is a destination that swaps one
archive for another.

Until now an archive said who wrote it in three ways, and which one applied depended on who wrote
it.

- An archive a person's device wrote carried a mark keyed from the recovery words. Only somebody
  who already held the words could check it.
- An archive a machine wrote carried the machine's own signature, by a key that is in no key log.
  It meant something only to a device that had recorded that key when the machine was paired. A
  fresh device has no such record, so the restore took the key from the request.
- Since Amendment 6 an archive of an Identity Agent with owners also carried the identity's own
  signature, checked against its key log. A restore by the recovery words never read it.

And a request could switch the check off: a restore by the words took `accept_unattributed`, which
opened an archive that said nothing of who wrote it, and `expected_writer_key_b64`, which chose
the key a machine's signature was checked against. Both came from whoever called the route.

Three marks, a table of known machines and two request fields are a lot to get wrong, and the one
mark anybody can check without a secret or a record, the identity's signature, was the one the
commonest restore ignored.

### Decision

**1. Every archive carries its identity's signature.** The Identity Agent that writes an archive
signs it with the identity's own key that it holds: the key at index 0 of the key state in force at
the last event of the key log the archive carries. It is one indexed signature, as Amendment 6
made it, over the same text: the identifier, the place in the key log (`kel_sn`, `kel_said`), when
the archive was made, whether it is complete, the ciphertext's digest, a commitment to the content
key, and the digest of the rest of the header. So it covers every slot, the policy, the sections
and the format version. A person's device signs what it writes, whatever opens it.

Why that key: it is the only key the identity's key log itself vouches for, so anybody who holds
the log checks it, with no record of which machines an identity has and no secret. The device
derives it from its root seed and uses it unattended. On a person's device it is the identity's
only key. On a machine with owners it is the key an ownership ceremony puts first (ADR-087), and
the owners' keys beside it sign nothing here: a daily backup does not wait for them, and they
approve the restore.

**2. The place signed is the last event of the key log the archive carries.** The writer reads it
from the very sections it collected, so the header's place and the archive's own key log cannot
differ. An archive that would carry no key log is not written.

**3. An Identity Agent that cannot sign writes no archive.** Where it does not hold its identity's
own key at index 0 of the key state in force (it has no identity, its witnessed log no longer
lists its key, or its keys were handed to its owners), no archive is made, and status says so:
`not_backed_up` with the code `cannot_sign_as_the_identity`. An archive without the signature is
refused by every restore, so writing one would be a backup in name only (Amendment 10 made the
same choice for an archive only its writer could open).

**4. A restore checks the signature, by one set of functions, and nothing else about who wrote the
archive.** In this order, and nothing of the archive but its key log is read until all of it holds:

Before any key or word is tried, from the file alone:

1. the framing (`not_an_archive`; `archive_damaged` where the file ends inside its header);
2. the format version is one this software reads (`archive_newer_than_this_software`);
3. the header is in its one form (`header_not_canonical`);
4. the header carries all five of its identity's fields (`archive_not_signed`);
5. the ciphertext is the one the header names (`ciphertext_mismatch`). A body cut short or changed
   stops here.

Once the content key is held:

6. the content key is the one the header commits to (`content_key_mismatch`);
7. the key log the archive carries verifies, from its founding, every event signed, as the log of
   the identity the header names (`not_this_identity`);
8. the header's place is in that log (`archive_not_in_log`);
9. the signature checks against the key state in force at that place
   (`identity_signature_invalid`, or `not_the_machines_key` for a key at another index);
10. the secret that restores makes the key that signed (`seed_does_not_make_this_key`): the
    recovery words' seed on a person's device, the archive's root seed on a machine. On a
    person's device the archive must also carry its root seed, and it must be the one the words
    make (decision 5).

A restore by the recovery words makes all ten. A restore by an owner's approval makes the same
checks with the same functions; its key log is the archive's own joined to the one the identity's
witnesses hold, and an archive with no signature keeps the code its contract already gave it there
(`archive_not_eligible`).

**5. A key rotated away since still signed what it signed, and signs nothing new a restore
takes.** The signature is checked against the keys in force at the archive's place, never the
newest. Whether an older archive may still be restored is the rule ADR-061 section 10 already has:
every key change after it must be the seed's own. A person's are, and the restore says how many
came after. A machine replaced by a restore got its key through a salt the old machine cannot make
(Amendment 12), so its earlier archives are refused `keys_moved_since_this_backup`.

The signature alone does not stop a key that was rotated away from signing a new archive.
Somebody who kept a person's generation-g private key, and not the root seed, after the person
rotated to g+1 can write contents of their choosing, carry the key log cut off where g was in
force, sign at its tip with g, backdate it, and seal it to the person's public sealing key. The
words open it, the log verifies, the signature checks at its place, the words' seed makes key g,
and the witnessed log's later rotations are the seed's own. So **on a person's device a restore
also requires the archive to carry its root seed, and that seed to be the one the words make**,
and refuses one that carries none with `seed_does_not_make_this_key`. Every archive a person's
device writes already carries it: the device holds the seed whenever it holds an identity, and a
backup that cannot read the seed is not made. The holder of a rotated-away key does not have it.
On a machine the archive's root seed is already what must make the signing key.

Two other ways were weighed.

- *Require the signing key to be the key in force at the tip of the witnessed log.* It closes
  the same hole, but it also refuses every genuine archive made before a rotation, and the
  person cannot tell a forged one from a genuine one. Telling them to "pick an older archive
  knowingly" is the choice the forgery relies on. A person who rotated and lost the device
  before the next backup would have no archive that restores.
- *Anchor each archive's digest in the key log.* That proves an archive existed while its key
  was in force, and it is not built (see the limits). Requiring the root seed closes this hole
  now, needs no change to the format, and keeps every genuine older archive restorable.

**6. The writer's marks are removed.** Nothing writes `written_by`, `writer_key_b64` or
`auth_tag_b64`, and nothing checks them. The mark keyed from the recovery words, the machine's
signature over its archives, the lookup in the record of an owner's machines and the key recorded
there, the request fields `accept_unattributed` and `expected_writer_key_b64`, and the refusals
`archive_unattributed`, `writer_key_mismatch`, `no_record_of_machines`, `archive_replaced` and
`writer_key_not_derived` are gone. A machine's backup signing key remains: it signs the answers of
a founding and of a restore, never an archive.

**7. Format version 3.** An archive signed by its identity that carries no writer's mark is
version 3, and every archive this software writes is one. A header of version 3 that carries a
writer's mark is refused: no writer makes one. Software from before this amendment does not
restore a version 3 archive (see the limits).

**8. Archives made before this amendment.**

- A version 1 or 2 archive that carries its identity's signature, as an Identity Agent with owners
  has written since Amendment 6, is read and checked the same way. Its writer's mark is bytes the
  header keeps, so that the header keeps its one form and the digest its identity signed, and
  nothing checks them.
- **An archive without its identity's signature is refused, in every version, whatever the request
  says.** That is every archive a person's device wrote before this amendment. Such an archive
  needs the device that made it: updated, that device makes a signed one.

**9. An update makes the signed copies without being asked, and reads no archive to do it.**

- *The copy on the device.* What a copy must hold (Amendment 13) now includes that it is signed.
  So every copy recorded before this amendment has a marker that is not the marker now, and so has
  a copy with no marker recorded at all. The comparison made at every start finds the copy behind
  and writes a complete signed one. No archive is opened to find that out.
- *Each destination.* The backup configuration records when this Identity Agent's archives began
  to be signed. A destination whose last complete archive is older holds none a restore would
  take: the next run is made complete for it, as a machine with owners already does for archives
  sealed to its owners alone, and the first start after the update asks for that run.

### What an update does and does not read

Updating the software of an installation restores nothing and reads no archive made before the
update.

- *A person's device, or a development image that keeps its volume.* Its start migrates its
  store, starts its timers and compares the copy on the device by its marker. The only archive it
  opens is the one it has just written, to check it.
- *A sealed machine whose image changes.* Its volume opens only for the launch that sealed it
  (ADR-043), so a new production image is a new machine, and the identity reaches it by a restore
  an owner approves. That restore already refused an archive without the identity's signature
  (Amendment 6), so this amendment refuses nothing there that was restored before it. A refused
  restore leaves the old volume untouched, and the old image still opens it, so a machine moved
  before it had a signed archive can be started again to make one.
- *A recovery by the words that is waiting.* Where a person chose a wait before a restore
  finishes, the archive is kept for the wait and opened again at its end. If the device is updated
  to this amendment during the wait and the archive is not signed, the restore is refused at the
  end. See the limits.

### Limits

Each says which kind it is.

- **A lost device whose only backups were made before this amendment cannot be restored by this
  software.** The archive is not signed, and the device that could sign a new one is gone.
  Software from before this amendment still restores it, after which an update signs. *Accepted by
  design:* reading such archives means keeping the mark keyed from the words, and the request
  fields that pass it over, for good.
- **A recovery that is waiting when its device is updated is refused at the end of the wait**,
  where its archive is not signed. It is finished before the update, or made with the software
  from before it. *Accepted by design*, as the limit above.
- **Software from before this amendment cannot restore a version 3 archive, and does not say
  "update" first.** It looks for the writer's mark before it reads the version, and finds none. By
  the recovery words it refuses `archive_unattributed`, and says the archive was made by a newer
  version only when told to accept an archive with no mark. In a restore an owner approves it
  refuses `writer_key_mismatch` on an owner's device that recorded the machine's key, and
  `ciphertext_mismatch` on a machine. So an archive made after the update is restored only by
  devices that have updated too. *Accepted by design:* an earlier version cannot be taught a code
  after the fact, and an archive that kept the mark to please it would keep the mark for good.
- **An older archive that is genuine can still be the one restored.** The signature says who made
  an archive and at which place of the key log, not that no newer one exists. A restore shows when
  it was made and how many key changes came after. *Not built yet:* anchoring each archive's
  digest in the key log, which this format carries without a change.
- **Whoever holds the root seed can sign an archive.** They hold the identity's key.
  *Accepted by design:* they are the identity.
- **The key log and the body are decrypted before the signature is checked.** Anybody can seal to
  a public key, so anybody's bytes reach those parsers once the words open a slot. Nothing but the
  key log is read, and nothing is written, before the signature holds. *No fix is known yet* that
  does not put the key log in the clear header, where every destination would read it.
- **In an archive of version 1 or 2 the writer's tag is not covered by the identity's signature.**
  It was made after the identity signed. Nothing reads it, so changing it changes nothing.
  *Accepted by design.*
- **The signature is not the identity's whole signing threshold.** Where owners' keys are in the
  key state it is the machine's own key alone, as Amendment 6 decided. It proves which Identity
  Agent made the archive, not that the owners agreed to the backup; they approve the restore.
  *Accepted by design.*

### Consequences

A person restoring sees one of a short list of refusals that are about the file, and is not asked
for their words again for any of them. A front end that sent `accept_unattributed` or a writer's
key stops sending them: the routes ignore both, and neither restores an archive that is not signed.
A front end shows `archive_not_signed` as an archive made before archives were signed, and says to
open the Identity Agent that made it, update it, and make a new backup.

The record of an owner's machines no longer holds a key archives are checked against, and a device
that lost that record, or never had it, checks a machine's archive as well as one that kept it.

## Amendment 15, 2026-12-22: every owner's key opens an owned Identity Agent's backups, and a copy a day old is made again

### Context

This decision says any one owner restores an owned Identity Agent. Its backups were sealed to one
owner's key: the founding owner's, or that of the owner who asked for a replacement (ADR-087). An
owner brought in by an ownership ceremony sent a backup key in the redeem they sign, and the
machine did not record it. So an organisation of three owners whose founding owner lost their
device and words had backups nobody could open.

And a machine nobody sits at wrote a copy on itself only when what Amendment 13 names changed, so
everything else in that copy could be months old.

### Decision

**1. The keys an owned Identity Agent seals to are those of the owners its key log names.** Each
owner who accepts an ownership ceremony gives a backup key and their owner bytes, in the text their
owner identity and their owner key both sign. The machine holds them with the ceremony. Once the
ceremony's rotation is made it records them:

- an owner who took part has the key they gave, or, where they gave none, the one recorded before;
- an owner carried forward without taking part keeps the one recorded for them;
- an owner the rotation no longer names has none.

A ceremony that ends without its rotation changes nothing, and the keys given for it are dropped.
Whether the rotation was made is read from the key log: a machine that stops once it is there, and
before anything else is recorded, finishes at its next start, or before the next ceremony begins,
and that ceremony cannot be abandoned. A ceremony that brings somebody in and would leave more than
40 owners is refused. A replacement of a machine does the same for each owner who takes part; a
restore does not, since the archive carries the keys. No answer the machine gives about a ceremony
carries them.

The keys are changed in the backup configuration under one lock with every other change to it, so
a setting written at the same moment does not put back the owners before.

**2. Which owner gave each key is recorded** in `owners_backup_keys.json`, in the data directory,
so every archive carries it. A machine from before this amendment holds one key and no such record:
that key is the owner's it was sealed to in the same act.

**3. A key that would harm the other owners is refused when it is given:** one nothing can be
sealed to, since every archive is sealed to every owner; one not written the one way standard
base64 writes it; and a key or owner bytes that another owner gave. A founding and a replacement
take a list of keys from one owner. Where all the owners' keys together are more than 40, the most
the volume's recovery record has room for, each owner keeps the first they gave. Whether a key
comes from the owner's own recovery words cannot be checked by the machine; a wrong one leaves out
only the owner who gave it.

**4. When the owners change, everything sealed to them is made again.**

- *The copy on the device.* The keys are in the marker (Amendment 13), so the copy is behind and a
  new one is written.
- *Each destination.* The record of what was sent names the set of keys the last complete archive
  was sealed to. Once that is not the set now, the next archive is complete: an owner brought in
  could not open the one the changes would rest on.
- *The owners' recovery slot of a sealed machine's volume* (ADR-043) is replaced: a new secret,
  sealed to the owners now. The old slot is taken out of, and the new one added to, one checked copy
  of the header in memory, which is checked again and only then written, so a step that fails leaves
  the slot there was. A machine that stops during that write still opens its volume with its own
  launch's key. The backup configuration records whom the slot was made for. A slot that could not
  be replaced, or that nothing says whom it was made for, is replaced at the next start.

**5. The newest copy on the device is owed again once it is a day old,** though its marker is the
marker now. It is made at the same comparison, in the same way, as one that is behind
(Amendment 13, decision 5). It is not behind, and status does not say so: `last_copy_on_device_at`
says when it was made. A copy dated a day or more ahead, by a clock since put back, is owed again
too.

The tests: `TestAnOwnerBroughtInOpensTheOrganisationsBackupsUntilTheyAreRemoved` brings a person in
through two real Identity Agents and opens the copy and the archive with what each owner's words
make, before, while and after they are an owner.
`TestAChangeOfOwnersSendsACompleteArchiveTheOwnersNowOpen` reads the kind of each archive sent.
`TestTheRecoverySlotIsMadeAgainOnARealVolume` replaces the slot with cryptsetup and asks cryptsetup
which secrets open it. `TestAMachineStoppedOnceItsOwnersChangedFollowsThemLater` stops the machine
once the rotation is in its key log. `TestASettingWrittenWhileTheOwnersChangeKeepsTheNewKeys`
writes settings while the owners change.
`TestAnOwnedMachineKeepsACopyOnItselfAndMakesItAgainEveryDay` runs an organisation's machine whose
copy turns a day old.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| Archives and copies made before an owner was removed still open for them, and so does one that was already being made. | Accepted by design | No: everything made after is sealed to the owners there are. | None: a file that has left cannot be recalled. | none needed |
| Replacing the volume's recovery slot does not change the volume key, so an owner since removed is certain to be shut out of the disk only once the volume is encrypted again. | Not built yet | Partly, where a removed owner can reach the disk. | Encrypt the volume again under a new key when an owner is removed. | tracked |
| An owner whose key the machine was never given cannot open its backups until they take part in an ownership ceremony other than a restore's. | Not built yet | Partly, for owners brought in before this change or carried forward in a replacement. | Their device gives the key, signed as that owner, with no ceremony. | tracked |
| Where no owner who stays has a key on the machine, it goes on sealing to the keys it has, a removed owner's among them. | Not built yet | Partly, in that case. | As the limit above. | tracked |
| A recovery slot that could not be replaced is tried again only at the next start. | Not built yet | No: it is replaced then. | Try again at an interval, and say so in status. | tracked |
| Where two owners give the same owner bytes in one ceremony, the second is refused, whoever they belong to. | Accepted by design | No: the refusal names who gave them, and the ceremony is begun again. | None: only an owner's own device can tell whose they are. | none needed |

### Consequences

An organisation is restored by any owner who has the archive and their words, with the approvals
its threshold asks for (Amendment 12). Bringing an owner in, or removing one, costs one complete
archive to each destination, and so does the update to this amendment.

## Amendment 16, 2026-12-22: archives are made through a file, a backup is owed by the age of the last one, and one that did not finish waits

### Context

The copy an owner's own device carries home (Amendment 8) and the archives sent to destinations
are as large as what the Identity Agent holds. This amendment has each made through a file, a
section at a time, so that making one takes a small and fixed amount of memory whatever its
size; says when a backup to the destinations is owed, from what is recorded on the disk; and
says what happens to a backup that began and did not finish.

### Decision

**1. A copy for an owner's device is made through one file and sent from it.** Its sealed body is
written, a section at a time, to a file in a working folder of its own in the data directory; its
header, which is signed over the body's digest, is made after and held in memory. Header and file
are checked together a piece at a time, as every archive is before it counts (Amendments 9 and
14): the digest, opened with its own key and compared with what was written, complete, only owners
can open it, the identity's signature. Then the file is read once more for the length and digest
of the whole, which are sent before its bytes, with a last comparison against the digest the
checks saw. The header is sent, then the file, and the file is removed however the request ends.
What an earlier run left unfinished is removed at the next start. The working folder is never inside an
archive.

The archive is the one there was: the same bytes in the same order, opened by the same restore.

It is made holding the lock the copy kept on the device is made under, so the two never use the
volume's free room at once, and the lock is let go before anything is sent.

**2. A copy sealed to the owners before is not sent.** Whom the archive is sealed to is compared
with the owners recorded when the making began and again once the file is checked. Changed, the
file is dropped and the copy made once more; changed again, nothing is sent and the caller is told
by a code (`the_owners_changed`).

**3. Room is asked for before anything is written.** A copy for an owner's device needs one file:
four thirds of the data, a fiftieth more, and the snapshot of the largest database. The copy kept
on the device needs two, since it joins header and body in a second file. Beyond that, 64 MiB are
left for everything else the Identity Agent writes. Without the room nothing is made and nothing
is removed, and the refusal (`no_room_for_a_copy`, 409) says how many bytes are needed and how
many are free. A volume that fills part way is answered the same, and what was written is
removed. The newest two copies already kept are never removed to make room.

**4. The device keeps the newest two copies of its own,** where Amendment 13 kept three. The
oldest is removed only once the new one is whole, checked and in place. Where there is no room to
make another, the one there is stays, and status says so (`copy_on_device_has_no_room`, with the
bytes needed and free) until a copy is made. A device that holds more than two, from when more
were kept, is brought to two before room is asked for. There a copy counts only if its file reads
back whole, its body's digest being the one its header names: what is removed is older than the
newest two that do, so a device that has not two whole copies keeps every one it has, and a
refusal for no room that follows names what was removed. A copy that holds messaging keys is never
removed while no other copy on the device is known to hold the same ones: it stays beside the two
until one is. It is replaced under its own name only by a copy known to hold them. One copy is known to hold what another holds where their headers name
the same messaging keys by digest, or where it was made later and lacked no keyset the other had. A
record beside the copies, not carried in a backup, says which was made later and what each lacked. A
copy without a record counts for no other, and one made later holds what it holds only where it
lacked nothing. An archive whose header cannot be read stays. A keyset whose own file is gone from
the device is not noticed, and a copy made then lacks nothing.
A copy is listed before it is made, and the list is written whole or not at all, so a copy put in
its place by a device that stopped before recording it is still counted.

**5. A backup to the destinations is owed by the age of what they hold.** It is asked at a start
and every hour after. A destination that is turned on is owed an archive when it has never been
sent one, or when its last success is 24 hours old. With the daily backup turned off none is owed
by age. *(Changed 2026-12-30.)* A machine the identity founded is a destination only once the
person adds it. A destination recorded before that stays as it is. Where the owners are
not the ones the destinations' archives are sealed to, because they changed while one was made or
since, every destination that is not failing is owed one at once. What was sent before can still
be opened by the owners it was sealed to: an owner who has been removed keeps what they could
already open, and is sealed nothing made after. A date that far ahead, written under a clock since put back, is old too. A
destination that is failing is tried again by the time of its last try: after an hour, then two,
doubling to a day. The count of 24 hours from the start of the process is gone.

**6. That a backup began is written to the disk before anything of it is, and that it ended when
it has,** well or badly, in `backup_under_way.json` in the data directory. The file describes this
machine and is in no archive. A start that finds one begun and never ended knows it did not
finish. That kind of backup (the copy kept on the device, the copy for an
owner's device, the backup to the destinations) is then not begun before a time: ten minutes
after the start that found it, twenty after the next time running, doubling to a day. Each kind
waits by itself. Until then whatever asks by itself is refused with the time
(`a_backup_did_not_finish`, 409), and a person who asks is given one try in each wait. One that
finishes clears it. A next try dated further ahead than a day is not waited for. One that ends in
a panic leaves the record as begun and removes its file. Where the record cannot be written, a
backup nobody asked for is not begun.

A caller says that a person asked in the body of the request, `{"asked":"by-a-person"}`, which is
what a controller signs.

**7. Status says what happened to the copy for an owner's device** (`owners_copy`): when one was
last handed over whole, and when and why the last one failed, with its code. Handed over is not
kept: only the device that took it knows it saved the file. And it lists each kind of backup that
did not finish, with the times running and the next try (`did_not_finish`).

**8. The answer is not cut off while its caller reads.** The time the server allows a whole answer
is too short for an archive of this size on a slow line. This answer has 30 minutes to be made,
and from its first byte each piece sent puts the limit two minutes further off, up to a limit on
the whole of ten minutes and the time its size takes at 32 KiB a second. A caller that stops
reading, or reads slower than that, is given up on and the file removed. The route that writes a
copy on the device answers no room and not tried again yet with the same codes, 409.

**9. An archive for the destinations is made through a file and sent from it,** as decision 1
makes the copy for an owner's device: the body in one file, the header in memory, every check on
the two together, and the file removed when the run ends. A complete archive is one pass over
what the device holds. One that holds only what changed is two: the first reads every section for
its digest and holds none, and what differs from the digest recorded is picked; the second writes
the sections picked. What is recorded afterwards is the digest of each section as it was written.
A section that changed between the passes and was not picked keeps the digest it had, so it
differs at the next run and is sent then. The state of the chain, which the header names, is
worked out once the body is written and before the header is made.

Each destination is given the archive to read, and its length. A folder is written a piece at a
time under a name of its own that no archive has, renamed once whole, and the folder synced before
the destination is recorded as holding it; what a run that never ended left under such a name is
removed by a later run once it has gone unwritten for an hour. One run to the destinations is made
at a time, whatever began it. A paired machine is sent the request it
was always sent, byte for byte, its base64 written as the file is read and its length said first.
That request has no limit on the whole; it is given up when nothing of it has moved for two
minutes. Each store a person keeps (S3, Google Drive, Google Cloud Storage, Azure, WebDAV, SFTP,
SMB) reads the archive as it sends it; the two that sign or record a digest of the body read it
once more for that. A request that is made again, for a redirect or a connection that had gone
stale, reads the archive again from its beginning. The two stores that are written in place, SFTP
and SMB, write an archive under a name no archive has and that no listing answers, and give it its
own name once all of it is written and the file closed without an error; one that did not get
that far is removed, then or by the next run into that folder. Their connection is closed when
nothing has moved on it either way for two minutes, as a paired machine's request is: the error is
recorded against that destination and the run goes on to the others.

**10. A destination holds the complete archive its archives of changes follow, or is sent one.**
There is one chain for every destination, and an archive of changes restores only on top of the
complete archive it follows. A destination whose own last complete archive is older than the
chain's was not sent that one, and holds nothing a restore would take, whatever arrives after. The
next run is then a complete archive; if that fails too, a complete one is tried a day after one
was last tried there, which is recorded for each destination (`last_full_tried_at`), so a
destination that stays away makes one run a day complete and no more, however long ago it last
worked, and one that was never once reached the same. A record with no such time, from before it was kept, is tried once, which writes it; a
time more than a day ahead, written under a clock since put back, counts as old. Until one arrives, an archive
of changes that reaches it does not clear its error or count as a success.

**11. The client gives up on a line that is silent.** While an owner's copy arrives, a line on
which nothing comes for two and a half minutes is given up on, and an answer that has not begun
in 31 minutes is not waited for. A file left unfinished in the folder is removed by a later call
once it has not been written to for that long, so a second call into the folder leaves alone the
file the first is arriving in.

Room is asked for as in decision 3, for one file, and for an archive of what changed once what
changed is known. Without it no archive is made, and each destination's own record says why it
was not sent one.

Only an archive asked for as bytes, by a caller in the same process, is still held whole.

The tests: `TestACopyToCarryOfALargeDataDirectoryIsNeverHeldInMemory` makes a copy of 48 MiB
sealed to three owners and counts what was allocated: under a tenth of the data. `TestACopyToCarryOpensAsAnyArchive` opens it as a restore does and compares every file
and every database row. `TestACopyToCarryIsSealedToTheOwnersThereAreWhenItLeaves` changes the
owners while it is made. `TestACopyToCarryChangedInItsFileIsNotHandedOver` alters one byte of the
file before each set of checks. `TestACopyToCarryWithNoRoomIsRefusedAndRemovesNothing` fills the
volume before and part way. `TestAnOwnersCopyIsNotCutOffWhileItsCallerKeepsReading` reads an
answer for longer than the server allows one.
`TestAMachineThatRestartsOftenStillBacksUpDaily` starts a machine whose last archive is 25 hours
old. `TestABackupThatDidNotFinishIsNotBegunAgainAtOnce` leaves the record of one begun and never
ended. `TestAThirdCopyRemovesTheOldestOnlyAfterItPassesItsChecks` and
`TestWithNoRoomForASecondCopyTheOneKeptStaysAndStatusSaysSo` are decision 4.
`TestAChangeOfOwnersSendsACompleteArchiveThatIsNeverHeldInMemory` changes the owners of a machine
with 48 MiB, a folder and a paired machine to send to, and counts what was allocated: under a
tenth of the data. `TestASectionChangedBetweenTheTwoPassesIsSentByTheNextRun`
changes two files between the passes. `TestAPairedMachineIsSentTheRequestItWasAlwaysSent` compares
the request byte for byte, and `TestAPushThatStandsStillIsGivenUp` sends to a machine that says
nothing and to one that is slow. `TestAnArchiveCutShortOverSFTPIsNeverAtAnArchivesName` sends
an archive whose line fails half way to an SFTP server on a real connection: nothing stands at an
archive's name, and the newest a restore takes is the last whole one.
`TestADestinationWhoseCompleteArchiveFailedIsSentOneAtTheNextRun` and
`TestAnArchiveOfChangesDoesNotMakeGoodADestinationThatHoldsNoCompleteOne` run the sequence
through the service, and `TestADestinationThatStaysAwayMakesOneRunADayComplete` keeps one
destination away beside one that works. `TestADestinationNeverOnceReachedMakesOneRunADayComplete` does the same with one
that never worked. `TestAStoreThatAcceptsAndNeverAnswersIsGivenUp` connects to
a server that never answers. `TestAPairedMachineThatRedirectsIsSentTheArchiveWhereItPoints` and
`TestAStoreThatRedirectsIsSentTheArchiveWhereItPoints` answer with a permanent redirect.

*(Added 2026-12-30.)* A machine that holds archives for another receives each one into a file, a
piece at a time. It asks first whether it holds archives for the identity the request names, which stands
before the archive in the request, and it keeps the archive only once the whole request has arrived
and the archive has the length the request says.
`TestAStrangersBackupCostsNoMemory` and `TestABackupCutShortLeavesNothing` run it.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| The complete archive made straight after a restore goes live is held whole in memory. | Not built yet | Partly, for that one archive. | Make it through a file as the others are. | tracked |
| The stores a person keeps, other than Google Drive, give a whole request 120 seconds, so an archive too large to send in that time on the line there is fails each time. | Not built yet | Partly, for a large archive on a slow line: it is recorded as that destination's error. | Give it up when it stands still, as a paired machine's is. | tracked |
| Sending to a store a person keeps as the archive is read has been run against none of the real stores: S3, Google Cloud Storage, Azure, WebDAV and Google Drive against stand-ins, SFTP and SMB not at all. | Not tested | Not known until they are. | Run each against a store. | tracked |
| An archive of what changed reads everything the device holds once to find what changed, and takes a snapshot of each database twice. | Accepted by design | No: it takes longer, and holds nothing. | None needed. | none needed |
| A restore reads the whole archive into memory, where making it does not. | Not built yet | Partly: restoring a copy takes more memory than making it. | Open the archive into a file and apply it a section at a time. | tracked |
| A volume without the room makes no copy. | Accepted by design | Partly: it is said plainly, and there is still no new copy. | More room on the volume; decision 4 lowers what is needed. | tracked |
| The room asked for is worked out from the sizes of the files as they are read, so data that grows while the copy is made can still fill the volume part way. | Accepted by design | No: it is answered as no room and what was written is removed. | None needed. | none needed |
| An Identity Agent that is updated, restarted or loses power during a backup finds it unfinished at its next start, and waits ten minutes before that kind is begun again. | Accepted by design | No: the wait is short the first time, and a person has one try. | None needed. | none needed |
| Nothing is sent to the owner's device until the copy is made and checked, so the caller waits with nothing arriving, and something between the two that gives up on a silent request ends it. | Accepted by design | Partly, on a line that gives up sooner than the copy takes to make: about 3 seconds for 290 MiB here. | Hand the copy over in a second request, once it is made. | tracked |
| A copy that stops part way is begun again from nothing. | Accepted by design | No. | Resume it from where it stopped. | none needed |
| Owners are told only by a front end that asks for status. | Not built yet | Partly: an owner who opens nothing sees nothing. | Tell each owner's own device. | tracked |
| On Windows the tests of this amendment have not been run. | Not tested | Not known until they are. | Run them there. | tracked |
| Writing under another name and renaming is run against an SFTP server in the tests and against no SMB share: there is no SMB server to run here. | Not tested | Partly, for SMB. | Run it against a share. | tracked |
| The room asked for before a copy is cautious, so a copy that would have fit can be refused. | Accepted by design | Partly: near a full volume the device's own copy stops being renewed, and status says so. | Estimate from what the last copy took. | tracked |
| Where the volume has nothing free, the refusals are answered and none of them can be recorded, so status shows only what it showed before. | Not built yet | Partly: whoever asks is told, and status is not. | Answer status from what is held in memory, or ask for room when status is read. | tracked |
| A complete archive dated more than a day ahead, by a clock since put back, is followed by archives of changes until the clock passes it. | Not built yet | Partly, for a machine whose clock was wrong: what restores from that destination does not move until then. | Take a complete archive dated ahead as none. | tracked |
| That a folder is synced after a rename is not shown by a test: a loss of power cannot be made here. | Not tested | Not known until it is. | A test on a volume that can be cut off. | none needed |
| WebDAV is written by one request to the archive's own name, and a server may keep what had arrived of one that was cut short. | Not built yet | Partly, on such a server: an archive cut short can stand at an archive's name until the next complete one. | Write it under another name and move it (MOVE) once whole. | tracked |
| A run to the destinations that a person asks for while another is under way waits for it, and answers only when its own has ended; nothing says meanwhile that it waits. | Not built yet | No: the backup is made. The person waits without being told why. | Answer at once that a run is under way and that theirs follows. | tracked |
| That an SMB connection is given up when it stands still is not run: there is no SMB server here, and the port is fixed. | Not tested | Partly, for SMB. | Run it against a share. | tracked |
| A destination that failed twice running holds no complete archive for up to a day, and says so. | Accepted by design | Partly, for that day. | None: sooner would make every run complete while it cannot be reached. | none needed |

### Consequences

An Identity Agent makes the copy its owners carry home in a small and fixed amount of memory
whatever it holds, with room on its volume for one more archive, and the archives it sends its destinations
the same way. A front end that asked without a body is
answered as before, and gets two new refusals to show. A machine that restarts often still backs
up daily. A backup that did not finish is tried again after a growing wait, and status says so.
