# How a key is made from the root seed

Every key an Identity Agent holds for a relationship, an asset or a role is
made from its 64-byte root by this contract. Each sentence here is one-way
once an identity is founded: a key made under it cannot be made differently
later, only rotated away from.

Package `keyderivation` is the Go reading. `key-derivation-vectors.json`
beside this file holds worked examples, and `../check_key_derivation_vectors.py`
is a second implementation, in Python with the standard library only, written
from this text.

**Where it is used.** Package `keyderivation` and both builders of a
pairwise founding event follow it, and every relationship key an Identity Agent
makes comes from it: contacts and other one-relationship identifiers, sign-ins
and named parties, assets, URL relay enrolments, the witnessing key, the log
signer, owner keys and owner identities (ADR-089 Amendment 1). The random
bytes a purpose 1, 3, 5, 6 or 8 key is made from are recorded before use and
never used twice. Relationships made before are on the earlier tree (scheme 0):
they are read and signed for as they are, and nothing new is made there.

*Every claim below that a key "cannot" equal another, or reveals "nothing", is
a claim about what can be computed: it holds unless SHA-256 or HMAC-SHA512 is
broken.*

## What this contract does not make

These keep the derivation they have, on the earlier tree under
`m/44'/0'/0'`:

| What | Path or method |
|---|---|
| The identity's own classical keys | `m/44'/0'/0'/0'/j'` (ADR-061 section 1, `backup/identity-key-vectors.json`) |
| Its post-quantum next keys | `m/44'/0'/0'/7000001'/j'` |
| Its messaging keysets | `m/44'/0'/0'/7000002'/g'` |
| A machine founded by an exchange | `m/44'/0'/0'/r'/j'` through its founding salt (ADR-087 Amendment 1) |
| The record identity | `m/44'/0'/0'/10000001'/j'` |
| The backup, vault and tag keys, the key a machine's backups are sealed to by an owner identity's position (`backup.DeriveOwnerSealKeypair`, label `…-owner-v1`), and a utility app's sealing key | HKDF-SHA256 with their own labels |

## The root

The root is 64 bytes. For a person it is the BIP39 seed of the recovery
phrase: PBKDF2-HMAC-SHA512, 2048 rounds, over the phrase's words joined by
single spaces in Unicode form NFKD, with the salt `mnemonic` and an empty
passphrase. For a machine it is 64 random bytes. A root of any other length is
refused. The contract asks only for 64 bytes, so a change in how a phrase is
read changes the reader, not this contract.

## The path

Fourteen steps:

```
m / 44' / 0' / 1' / purpose' / n1' / n2' / n3' / n4' / n5' / n6' / n7' / n8' / algorithm' / generation'
```

**A tick.** Every number written before a tick is below 2^31. `x'` is the path
element x + 2^31, as a 32-bit unsigned number, as SLIP-0010 defines a hardened
step. No number in this contract has its top bit set before its tick is
applied.

44 and 0 are kept from the earlier tree; they mean nothing of BIP44 here. The
third step, 1, is the **scheme**. The earlier tree is scheme 0. Nothing made by
this contract can equal a key of the earlier tree: the paths part at the third
step and have different lengths. Each relationship's record says its scheme,
so a later change adds scheme 2 and never guesses.

**n1 to n8.** Take SHA-256 over the 4 bytes of `instance` as an unsigned
32-bit number, little-endian, followed by the bytes of `context`. Nothing else
is hashed: no length, no separator, no purpose. Read all 32 bytes of the result
as eight unsigned 32-bit little-endian numbers, in order (bytes 0 to 3, 4 to 7,
and so on to 28 to 31). Clear the top bit of each. Those are n1 to n8: 248 bits
of the hash are in the path.

**How this relates to SLIP-0013.** SLIP-0013 concatenates the index,
little-endian, with the URI, hashes it with SHA-256, truncates the hash to 128
bits, splits it into four little-endian 32-bit numbers and hardens them. So
n1' to n4' are exactly SLIP-0013's A' to D'. Its worked example
(`https://satoshi@bitcoin.org/login`, index 0, hash
`d0e2389d4c8394a9f3e32de01104bf6e8db2d9e2bb0905d60fffa5a18fd696db`, path
elements 2637750992, 2845082444, 3761103859, 4005495825) is a test in the Go
package and in the checker. This contract differs from SLIP-0013 in three
stated ways: it does not truncate (n5 to n8 are the other 128 bits), the path
is under this tree and not `m/13'`, and two steps follow the numbers. It is
SLIP-0013's method, not SLIP-0013.

Two purposes given the same context hash to the same eight numbers. Their keys
differ because the purpose is a step of the path before them.

**The function.** SLIP-0010 for Ed25519, as ADR-061 section 1 states it:
HMAC-SHA512 keyed with `ed25519 seed` over the root, then one HMAC-SHA512 for
each step. The 32-byte child key at the end of the path is the seed of the key.
Nothing else is applied. No SLIP-0010 Ed25519 child is ever invalid, so there
is no rule for trying again.

## The algorithm: one derived seed is one algorithm's key, for ever

| `algorithm` | The 32-byte child seed is | The key |
|---|---|---|
| 0 | an Ed25519 seed (RFC 8032) | The classical signing key. |
| 1 | an ML-DSA-65 seed (FIPS 204, the 32-byte ξ of key generation) | The post-quantum signing key. |

An algorithm not in this table is refused. A later algorithm takes the next
number, and with it a subtree no earlier key is in. No child seed is ever given
to two algorithms: the algorithm is a hardened step of the path, and
`keyderivation` hands a caller a key of the algorithm it asked for, never the
child seed.

**The generation** is 0 to 2^31 − 1, for either algorithm; 2^31 or more is
refused. Generation 0 founds, generation 1 is the first key rotated into, and
so on.

**Which post-quantum key goes with which classical key.** The post-quantum key
beside the classical key of generation j is algorithm 1, generation j: the same
j. Where an event commits to the classical key of generation j, it commits to
the post-quantum key of generation j with it. (The identity's own keys follow
ADR-061 section 1, where post-quantum generation j goes beside classical key
j + 1. That rule is fixed by its own vectors and is not this contract's.)

**The post-quantum key and its commitment**, as ADR-061 section 1 freezes them:
the ML-DSA-65 public key is the 1,952 bytes FIPS 204 key generation gives from
the 32-byte seed. Its text form is `2AAE`, then one zero byte and the 1,952
bytes in URL-safe base64 without padding: 2,608 characters. Its commitment is
the BLAKE3-256 digest of those 2,608 characters, as the text form of 32 bytes
under the code `E`. `2AAE` is the code proposed for this key in CESR and is not
yet assigned; ADR-061 section 1 says what happens when one is.

## The purposes

A purpose not in this table is refused.

| Purpose | Number | `context` | `instance` |
|---|---|---|---|
| **A contact**, and every other pairwise identifier made for one relationship before the other party is known | 1 | Exactly 32 random bytes, drawn from the operating system when the relationship is made. | Any value but 0 is refused. |
| **A relationship with a named party** | 2 | The party's KERI identifier, as below. A key is derived only after that party's key log has been verified to derive that identifier. | 0 for the first. A later number is a fresh identifier with the same party. |
| **An asset** | 3 | The asset record's `id`, as its ASCII bytes: exactly 32 lower-case hexadecimal characters. | Any value but 0 is refused. |
| **A URL relay enrolment** | 4 | `private:` or `public:`, followed by the relay's address in its one form, as below. | 0 for the first. A later number is a fresh address at the same relay. |
| **The witnessing key** | 5 | Exactly 32 random bytes, kept in the witness's own record. | Any value but 0 is refused. |
| **The log signer** | 6 | Exactly 32 random bytes, kept in the log signer's record. | Any value but 0 is refused. |
| **The owner of an organisation** | 7 | The KERI identifier by which the organisation's key log names this owner. | Any value but 0 is refused. |
| **The owner of a machine** | 8 | Exactly 32 random bytes, drawn when the owner identity is made, and carried by the machine and its backups. | Any value but 0 is refused. |

Numbers 9 to 15 are free for later purposes. Numbers 16 to 31 are reserved for
keys a holder needs to present a credential without being linked: a key for
each issued copy, or a holder's secret for a blinded signature. Every number
not in the table is refused today, so a later purpose adds a subtree and
changes no key that exists.

**A KERI identifier as a context** (purposes 2 and 7). Exactly 44 ASCII
characters that are a valid CESR text form of 32 bytes under a supported code:

- The first character is `E`, `H` or `I` (a self-addressing identifier under
  BLAKE3-256, SHA3-256 or SHA2-256) or `D` (an Ed25519 key that can rotate). No
  other code is supported: `B`, a key that cannot rotate, is refused.
- The second character is one of `A` to `P`. (The 44 characters are the text of
  one zero byte and 32 bytes with the first character replaced by the code, so
  the second carries only four bits.)
- The other 42 characters are each one of `A`–`Z`, `a`–`z`, `0`–`9`, `-`, `_`.
- Anything else is refused, including 44 legal characters that fail these rules.

**Which identifier is the context of a named party is fixed by the party's own
key log, never by a request.** If the party's founding event is a delegated
one, the context is the identifier of its delegator, the one that founding
event names, whose key log is verified as well. Otherwise it is the party's
own. So every party one delegator founds sees the same identifier for the
person, and the screen that asks the person names the delegator.

**A purpose 7 key has no founding event and no identifier of its own.** It is
only ever a key in another identity's list of keys. Its context is never that
identity's own identifier, which is the digest of a founding event and so does
not exist before it. An owner's next key is never committed to without the
post-quantum key of the same generation beside it.

**A relay's address in its one form** (purpose 4). `https://`, then the host,
then `:` and the port only where the port is not 443. Nothing else.

- The host is one or more labels joined by `.`, in lower case, at most 253
  characters in all. An international name is in its ASCII form (`xn--…`).
- A label is 1 to 63 characters of `a`–`z`, `0`–`9` and `-`, and neither begins
  nor ends with `-` (RFC 1123).
- The port is 1 to 65535 in decimal with no leading zero.
- Refused, among everything else that is not this form: a path, a query, a
  trailing slash, a trailing dot, a user name, a bracketed address, an
  upper-case letter, a character that is not ASCII, `http`, and the port 443
  written out.

## A founding event of a named-party relationship, and its identifier

The identifier is part of the contract, because "found again from the words
alone" is a claim about the identifier. Under the digest code `E` the founding
event is these 346 bytes of JSON, in this order, with no spaces:

```
{"v":"KERI10JSON00015a_","t":"icp","d":"<D>","i":"<D>","s":"0","kt":"1","k":["<K0>"],"nt":"1","n":["<N1>","<Q1>"],"bt":"0","b":[],"c":[],"a":[]}
```

- The text form of 32 bytes under a one-character code is one zero byte, then
  the 32 bytes, in URL-safe base64 without padding (44 characters), with the
  first character replaced by the code.
- `<K0>` is the Ed25519 public key of algorithm 0, generation 0, under `D`.
- `<N1>` is the digest of the 44 characters of the text form (code `D`) of the
  Ed25519 public key of algorithm 0, generation 1.
- `<Q1>` is the commitment to the ML-DSA-65 public key of algorithm 1,
  generation 1, as above.
- `<D>` is the digest of the 346 bytes with 44 `#` characters in both places of
  `<D>`. It is the identifier.
- One key. Two next-key digests, the classical one first. Thresholds "1" and
  "1". No witnesses. Nothing anchored.

**Every founding event of an identifier that can rotate, made from keys of this
contract, commits to two next keys**: the classical key of generation 1 and
the post-quantum key of generation 1, with the next threshold "1". An
identifier is the digest of its founding event, so this cannot be added later.
`iacrypto.BuildEd25519Inception` and the engine's `keriengine.InceptionOf`
build exactly these bytes and refuse to build a founding event without the
post-quantum commitment; the vectors hold both to them byte for byte.

**The digest is a coded parameter of the founding event, not of the
derivation.** Where the lines above say digest, read "the digest the code
names". One code is used for all three digests of a founding event: its
identifier and both next-key digests. The keys' own text forms do not change
(`D` and `2AAE`).

| Digest code | Digest | Standard |
|---|---|---|
| `E` | BLAKE3-256 | Published, not from a standards body. Written by this implementation. |
| `H` | SHA3-256 | NIST FIPS 202. |
| `I` | SHA2-256 | NIST FIPS 180-4. |

The same two keys founded under another code give a different founding event
and so a different identifier; nothing in the path changes. The vectors hold
one relationship founded under each of the three codes. This implementation
writes `E` only; writing `H` or `I` is work in the engine and its builders, and
none in the derivation.

## The sealing key of a machine's owner

This is the key for an owner identity made at purpose 8, named by its 32
bytes. It is a different key from the one sealed to today, which is named by
the owner identity's position (label `identity-agent-backup-seal-owner-v1`),
and it takes that key's place when owner identities are made at purpose 8; a
backup sealed to the earlier key is opened with the earlier key.

It is not a child of the path. It is HKDF-SHA256 (RFC 5869) with the 64-byte
root as the input key, the ASCII bytes `identity-agent-backup-seal-salt-v1` as
the salt, and as the info the ASCII bytes `identity-agent-backup-seal-owner-v2`
followed by the owner identity's 32 bytes. The output is exactly 32 bytes, and
those bytes are the X25519 private key as HKDF gives them, not clamped before
they are kept or compared. The public key is X25519 of them and the base point
(RFC 7748).

## Random bytes

Where random bytes are drawn and the operating system cannot give them, the
act is refused. The bytes are written to their record in the same transaction
that makes the relationship, before the key or anything made from it is shown
to anybody.

## Collisions and privacy

- **Two purposes, or two algorithms, sharing a seed** would take HMAC-SHA512
  giving two inputs the same output: the purpose and the algorithm are
  hardened steps of the path. No key is another's ancestor: every key here is
  at depth 14 under `m/44'/0'/1'`, every key of the earlier tree at depth 5
  under `m/44'/0'/0'`.
- **Two names of one purpose sharing a key.** A party that chooses its own
  names would need about 2^124 tries to make two of them share a person's key.
- **Linking two identifiers by their keys.** Each key is a hardened child.
  Holding any number of public keys, or even private child keys, gives no way
  to compute a sibling or the parent.
- **Learning the name an identifier was made from.** The name enters only
  through keyed hashes whose key is secret. Two parties cannot test "is this
  the person who signs in to that other party" without the root.
- **What can link them without the keys**: the network address a request comes
  from, when it is sent, and what the person chooses to share. These are not
  matters of derivation.
- **Two links that are intended.** Every party one organisation delegates sees
  the same identifier, because the context is the organisation's. Two devices
  holding the same words are one person everywhere.
- **An ML-DSA-65 seed made by a derivation named for Ed25519.** A SLIP-0010
  child is 32 bytes of HMAC-SHA512 output; nothing about it is special to a
  curve. The identity's own post-quantum keys are already made this way
  (ADR-061 section 1). It is not a published standard for ML-DSA. The
  algorithm step makes the choice explicit.

## The vectors

`key-derivation-vectors.json` is made from the 24-word phrase
`abandon … art`. It holds:

- 40 keys (7 of them ML-DSA-65), each with the exact bytes hashed, the hash,
  the fourteen path elements, the child seed and the public key, and for
  ML-DSA-65 the commitment: every purpose, both algorithms, generations 0 to 3,
  the largest generation and the largest instance, random bytes all ones, a
  context of each code under purposes 2 and 7, and relays with a port, the
  largest port and an international name.
- 9 founding events of named-party relationships with their identifiers, one
  relationship founded under each of `E`, `H` and `I`.
- 2 sealing keys of a machine's owner.
- 54 inputs that must be refused, each breaking one rule.

No vector's seed equals another's, or a key of the earlier tree at the branches
it keeps. The Go test checks each against `keyderivation`, the ML-DSA-65 keys
against FIPS 204 key generation, and the founding events under `E` against
both builders; the checker checks everything but ML-DSA-65 key generation.
