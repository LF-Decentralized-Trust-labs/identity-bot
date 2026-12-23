# ADR-089: Every Key Is Made by One Key Derivation Contract

**Status:** Accepted (2026-12-03)
**Date:** 2026-12-03
**Deciders:** Rob Andersen
**Supersedes:** ADR-082 (joining two of a person's identifiers with an organisation by one statement): under decision 4 there are never two to join
**Builds on:** ADR-061 (an identity's own keys from its recovery phrase), ADR-022 (the hybrid post-quantum suite), ADR-030 Amendment 2 (an owner holds a key of its own)

---

## Context

An Identity Agent holds keys for much more than its own identity: one for each website it signs
in to, each organisation it owns, each asset, each contact, each URL relay enrolment, its
witnessing key and its log signer. Until now those keys sat at an index under
`m/44'/0'/0'/index'/key'` that a counter handed out. A counter can go backwards when a device is
restored from an older backup, and then two relationships share a key. The purpose of a key was
not part of how it was made, so the key an organisation listed as its owner's was the same key
that signed every sign-in to that organisation's websites. And nothing published said how these
keys were made, so no other implementation could check them.

## Decision

1. **One contract makes every such key**: `identity-agent-core/contracts/key-derivation/key-derivation.md`.
   Every key is a SLIP-0010 Ed25519 child of the 64-byte root at
   `m/44'/0'/1'/purpose'/n1'…n8'/algorithm'/generation'`. Package `keyderivation` is its Go reading,
   and `key-derivation-vectors.json` with `check_key_derivation_vectors.py` are its worked
   examples and an independent check of them.
2. **The purpose is a step of the path.** Eight purposes are defined; any other is refused. Two
   purposes, or two algorithms, never share a seed.
3. **The name is hashed into the path.** n1 to n8 are the SHA-256 of the instance and the context,
   which is SLIP-0013's method without its truncation. Each purpose takes exactly one form of
   context and refuses every other.
4. **A key with a named party is made from the party's verified identifier** (purpose 2), and only
   after the party's key log has been verified to derive it. The party's own log decides which
   identifier: its delegator's, where its founding is delegated. The words alone find the key
   again, given the identifier. Nothing is counted.
5. **An owner key is a key of its own** (purpose 7, ADR-030 Amendment 2), made from the identifier
   the organisation's key log names its owner by. Where there is no such log yet, at an invite to
   found an organisation, no owner key is made (ADR-030 Amendment 3).
6. **An asset's key is made from its id** (purpose 3), so two assets cannot share a key.
7. **The algorithm is a step of the path.** One derived seed is one algorithm's key, for ever: 0 is
   Ed25519, 1 is ML-DSA-65. The post-quantum key beside the classical key of generation j is
   algorithm 1, generation j.
8. **Every founding event of an identifier these keys make commits to a post-quantum next key** beside
   the classical one. An identifier is the digest of its founding event, so the commitment cannot
   be added later.
9. **The scheme is a step of the path.** The earlier tree is scheme 0, and each record says its
   scheme. A relationship of scheme 0 is read and signed for as it was; nothing new is made there
   once its caller has moved.

The identity's own keys are not made by this contract. They stay where ADR-061 section 1 puts them.

## Consequences

- No counter is left on the sign-in store, and a restore cannot hand one key to two relationships
  there.
- Forgetting a party records the next instance, so the party sees a new person. The record is kept
  on the device that forgot, and travels in its backup. A recovery from the words alone, with no
  backup, has no such record and returns to the first instance, and so does a second device that
  holds the same words: a forgotten party then sees the old identifier again. This is accepted by
  design, because the record is the only thing that can say a party was forgotten.
- A party that founds a new identity has a new identifier, and the person's key with it is a
  different key: the party sees a new person. This is by design: the identifier is the binding.
- Every site one organisation delegates sees the same identifier for the person, because the
  context is the organisation's. This is intended and stated. It is also why ADR-082 is
  withdrawn: a person never holds two identifiers with one organisation to join. The same holds
  for organisations one delegator founds: a person who owns two of them has one identifier with
  both, made from the delegator's, and so one owner key in both, because an owner key is made from
  that identifier. Each organisation can see the owner key the other lists.
- Contacts, URL relay enrolments, the witnessing key and the log signer still make their keys on
  the earlier tree; they move to the contract with their own change.

## Amendment 1 (2026-12-05): the remaining keys move, and a draw of random bytes is never used twice

### Context

The last consequence above left contacts, URL relay enrolments, the witnessing key, the log signer
and the identity an owner's device founds to own a machine (an owner identity) on the earlier tree,
at indexes a counter handed out. A restore from an older backup sets that counter back, and the next
relationship then shares a key with one made since. Several of these keys have no named party to
make them from: a contact's own identifier is made before the other side is verified, and an owner
identity must be found again from the owner's words alone. They are made from random bytes. Random
bytes have their own fault: a random source that repeats, on a device that was cloned or whose
generator is broken, gives two relationships one key just as surely as a counter does.

### Decision

1. **Each remaining key moves to the contract.** A contact's own identifier, and every other
   identifier made for one relationship, is purpose 1 from 32 random bytes. An asset's id, from which
   its key is made (purpose 3), is 16 random bytes. A URL relay enrolment is purpose 4, with the
   relay's address in its one form as context (`https`, the host in lower case, port 443 dropped); an
   address not in that form, such as plain `http`, enrols with a purpose 1 key from 32 random bytes
   kept in the enrolment record. The witnessing key is purpose 5 and the log signer purpose 6, each
   from 32 random bytes. An owner identity is purpose 8 from 32 random bytes. A machine's founding
   salt is drawn the same way.
2. **A draw is recorded before anything is made from it.** The SHA-256 of every draw these keys are
   made from is written to a table of draws, under a primary key, before any key exists. The insert
   is the check: a second insert of the same digest fails, and only that failure is a repeat. The row
   that keeps the bytes is committed before anything made from the key leaves the process. A digest
   with no row is harmless: those bytes are only refused again.
3. **A repeat is drawn again at most twice, then refused** with `random_source_repeats`; for the
   witnessing key and the log signer it is refused at once, because a second draw would hide a fault
   that matters more than the act. Either way the fault is logged. A device that gives no random
   bytes refuses with `no_random_bytes`.
4. **What the rule does not cover, and why.** Keys made once per device and never shared between
   relationships are outside it: a device's DIDComm key sets, a machine's own identity, the hybrid
   key material of a message, symmetric keys (a disk, a backup's content, a gate, a call to a utility
   app), a TLS key, the development fallback for a device with no secure hardware, and the root
   itself. A repeat there is the device's random source failing outright, which no table can catch.
5. **A row keeps the bytes its key is made from**, and two rows can never hold the same bytes: a
   contact's and an owner identity's bytes are under a unique index. A contact's identifier and bytes
   are written once and never replaced: adding the contact again keeps them. No answer about a contact
   carries the bytes.
6. **A restore merges and never sets back.** The table of draws is the union of the backup's and the
   device's. Counters keep the larger value. A contact the device already holds with a key keeps its
   own identifier; a backup's contact whose bytes are another contact's refuses the restore, and an
   owner identity kept with other bytes refuses it.
7. **Every founding these callers make commits to two next keys**: the Ed25519 key and the ML-DSA-65
   key of generation 1, with a next threshold of one (decision 8). Assets and the record identity keep
   the founding they had.
8. **An owner identity is founded only with a witness, and handed out only once the witness holds
   its founding.** With no witness to name, nothing is kept. Where one is named and none receipts the
   founding in time, the identity is never handed out and its record is removed; the digest of its
   draw stays, so its bytes are never drawn again. Either way the answer is
   `owner_identity_needs_a_witness`.
9. **An owner identity's 32 bytes travel with its sealing key.** The founding claim and the request
   to add a signer carry them beside the key (`backup_seal_owner_bytes_b64`), in the signed text,
   and a key sent without them is refused. The machine writes them in each sealed slot of its
   archives (ADR-029 Amendment 11) and in its disk's recovery record.
10. **The witnessing key and the log signer's key are never carried in a backup.** A restored
    Identity Agent makes both again from new bytes. The log signer's record, carried, names every
    earlier signer by its public key, so the rows they signed are still checked; a record that cannot
    be read is refused, never written over.
11. **An identifier made for one use stays one use.** The identifier an add-contact request is
    signed with, and the one a linked-in add-on asks for, keep no bytes. The add-on is given a signer
    that signs one message, never a key event, and then forgets the key; no seed leaves the core.
12. **An add-contact request must ask for the identifier that signed it.** Approving one sends this
    Identity Agent's details to the address it names, so a request naming another's address is refused
    before it is shown.
13. **No index is handed out on the earlier tree's pools any more, and nothing made there is read.**
    A contact, asset, URL relay enrolment, witnessing key, log signer or owner identity made at an
    index (scheme 0) is refused where its key would be made, and an archive sealed to an owner
    identity of that kind is not searched for (ADR-029 Amendment 11).
14. **State from before this amendment is not supported.** No released adopter depends on it, so
    nothing is kept to read it: an Identity Agent that holds such state is founded again. Sign-in
    relationships, which an earlier change moved to the contract, are the one exception: one made
    before that change is still read at its index. So that such state never half works (a contact
    that cannot be signed to, an asset taken for one whose key is held elsewhere, a URL relay address
    changed without a word, a log written unsigned, every restore key refused), an Identity Agent
    that holds any of it does not start, and says what it holds and that it is founded again: a
    person's device from its recovery words, which make the same identity, and a machine by its
    owner. A backup that holds such state is refused whole before anything of it is restored.

### Consequences and limits

Each limit says what kind it is.

- **An Identity Agent made before this amendment does not start, and what it held is not carried
  over.** Its contacts' identifiers of ours, its assets, its URL relay addresses, its witnessing key,
  its log signer and the owner identities it made are not read, and a backup of it is not restored.
  *Accepted by design*: no released adopter depends on such state, and reading it would keep the
  index tree, and the restore that sets its counter back, in the code for good.

- **Two devices restored from one backup draw apart.** Each records its own draws, so neither can see
  the other's. Two draws of 32 bytes from working sources do not meet; two clones of one device
  image whose random state was copied could, and only the device that draws second, if it saw the
  first draw, can tell. *Accepted by design*: no table on one device can see another's draws.
- **A contact made after the last backup is not restored with its identifier.** Its bytes were never
  in a backup, and the words alone cannot make them. Adding the contact again gives a new identifier,
  and the other side sees a new relationship. *Accepted by design*: the bytes exist to make keys the
  words cannot.
- **Our own identifier with a contact can be restored behind what the contact has seen.** Its key log is in
  every backup, and a new event in it asks for a new one, but no witness holds it. After a restore
  from a backup older than the last event, or where the last event is lost from this device's
  database, the next event takes the place of one the contact may have been shown.
  So it does where this device went on from such a restore and a newer backup, with a longer log that
  parted from the one held here, is restored over it: the one held here stands. *Known fix, not built*: that identifier names a witness, as an owner identity does.
- **Deleting a contact whose row is damaged leaves our key log with it.** Where the row's bytes no longer
  make the identifier, the row goes and the log stays, and whoever knows the identifier of one of its events
  can then learn that it is kept here. *Accepted by design*: a row that only names a log must not delete it.
- **A contact cannot check a credential we issue to it from our own identifier with it.** The key log
  that proves the issuer is kept and is given to nobody, the contact included. *Known fix, not
  built*: the signed log, and proof that the identifier is ours, go to that contact with the
  credential, and to nobody else.
- **A restored Identity Agent is a new witness.** Identities it witnessed before the restore no
  longer get receipts from the key they named until they rotate to its new one. *Accepted by
  design*: a witness restored from a backup has forgotten what it saw since, and with its old key
  could receipt a second event where it had receipted one.
- **An add-contact request's identifier cannot be used again.** The contact the scanner records is
  that one-use identifier, so a message to it later has nobody to answer. *Known fix, not built*: the
  asker keeps the bytes of the identifier it hands out, as a contact does.
- **Code linked into the same process can still read the root.** The one-use signer stops the core
  handing out a seed, but an add-on compiled into the binary can load the root seed itself. *Known
  fix, not built*: the root is loaded only by a package the add-on cannot import.
- **Assets and the record identity commit to one next key.** *Known fix, not built*: the engine
  builds their delegated foundings with both digests, and assets move to a scheme that says so.
- **A relay enrolment's instance lives only in its record, and two devices restored from one backup
  share it.** *Known fix, not built*: the instance is kept where the table of draws is, and a
  restored device enrols afresh.
- **A machine is not told that an owner's device refused its archive for naming other owner bytes.**
  The device refuses with `header_names_other_owner_bytes` and the machine learns nothing. *Known fix,
  not built*: the device sends a signed outcome back.
- **A device holding only the words cannot yet open a machine's archive through a route of its
  own.** The backup package opens it from the header's bytes; no route asks a phone to. *Known fix,
  not built*: that route.
