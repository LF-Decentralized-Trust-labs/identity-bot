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
5. **An owner key is a key of its own** (purpose 7, ADR-030 Amendment 2).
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
