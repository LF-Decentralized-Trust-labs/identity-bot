# A founding by an exchange: what is signed, what the hardware vouches for, and how the keys are derived (ADR-087 Amendments 1 and 6, ADR-038 Amendments 2 and 4)

A machine founds its Identity Agent by an exchange with the owner's device:
offer, prepare, anchor, commit. This document is the whole of what another
implementation needs to sign and check the exchange's texts, to recompute the
offer binding a sealed machine's attestation covers, and to derive the keys of
an identity founded this way.

Worked examples: `../../server/founding-exchange-vectors.json` (the texts and
the binding), checked independently by `../check_founding_exchange_vectors.py`,
and `../../backup/founding-salt-key-vectors.json` (the salted derivation),
checked independently by `../check_founding_salt_key_vectors.py`. Both need the
`blake3` module. The Go readings are `prepareFoundingText`,
`cancelFoundingText`, `foundingStatusText` and `replacementText` in the server package,
`iacrypto.PairingOfferBinding`, and `backup.OwnKeyPath`.

## The one form of every text

One JSON object whose every value is a string, keys sorted, no whitespace.
`<`, `>` and `&` are written as themselves. U+2028 and U+2029 are written as
the six-character escapes `\u2028` and `\u2029`. The quotation mark and the
backslash are `\"` and `\\`; control characters below U+0020 are `\b`, `\f`,
`\n`, `\r` or `\t` where those exist and `\u00XX` in lower-case hex otherwise.
Every other character is itself, in UTF-8. A value that is not valid UTF-8 is
refused, never replaced, and a machine refuses a request body that is not valid
UTF-8 before it reads it.

Each text is signed as its UTF-8 bytes with Ed25519; the signature is written in
CESR under code `0B`. Each text carries a `role`, so a signature made for one is
never a signature over another.

## The request to prepare (roles `prepare_founding`, `founded_owner` and `owner_key`)

The claimer signs, with the key its own key log puts in force:

| Field in the text | From |
|---|---|
| `backup_seal_public_keys_b64` | the request's keys, in the order sent, joined by one comma (each is the key below) |
| `backup_seal_owner_bytes_b64` | the request's owner bytes, in the order sent, joined by one comma; **in the text only where the request sends them**, so a request without them signs the text it always did |
| `challenge` | the offer |
| `claim_token` | the request's `adoption_code` |
| `exchange_id` | the request |
| `founded_owner_aid`, `founded_owner_public_key` | the request's `founded_owner.aid` and `.public_key`, or empty |
| `machine_backup_signing_key`, `machine_public_key` | the offer |
| `owner_agent_endpoint`, `owner_aid`, `owner_oobi`, `owner_public_key` | the request |
| `owner_key`, `owner_next_digest`, `owner_next_post_quantum_digest` | the request: the key the founding lists after the machine's, and the digests of the owner's classical and post-quantum next keys |
| `owner_did` | lowercase hex SHA-256 of `IA-DIDCOMM-KEYS-V1` followed by the DID's `aid`, `ed25519`, `mldsa65`, `x25519`, `mlkem768` and `cipher_suite`, each preceded by its length in bytes as four bytes big-endian; empty where the request carries none |
| `role` | `prepare_founding` |

A separately named founding owner signs the same object with `role` set to
`founded_owner`. The owner key signs it with `role` set to `owner_key`, in
`owner_key_signature`, so the key the founding lists is one its holder
claimed for this founding. A field the request does not send is the empty
string; a machine refuses a request without the owner key, either next digest
or the owner key's signature, one whose owner key is the machine's own, or one
whose two next digests are the same.

The machine offers no next key. It prepares a founding whose signing keys are
its offered key, then `owner_key`, with signing threshold `["1","0"]` (the
machine's key alone signs, and the owner key carries no signing weight), and
whose next keys are exactly `[owner_next_digest, owner_next_post_quantum_digest]`
with next threshold `["1","1"]` (either of the owner's next keys alone may
change the identity's keys). It sets no configuration trait. The owner's
device checks this before it anchors (`../owned/prepared-founding.md`).

## The cancellation (role `cancel_founding`)

`{"challenge", "exchange_id", "owner_aid", "role"}`: the offer's challenge, the
exchange, and the claimer whose key the machine accepted at prepare.

## The request to replace a machine (role `replace_machine`)

A machine that waits to be owned takes the place of an organisation's lost one
through the owners (ADR-087 Amendment 6, ADR-038 Amendment 4). The owner who
asks signs, with the key its own key log puts in force:

| Field in the text | From |
|---|---|
| `backup_seal_public_keys_b64`, `backup_seal_owner_bytes_b64` | the request's keys and owner bytes, each in the order sent, joined by one comma; always in the text |
| `ceremony_id`, `exchange_id`, `expires_at`, `from`, `organisation` | the request |
| `challenge` | the offer |
| `machine_public_key` | the offer's `public_key` |
| `role` | `replace_machine` |

The waiting machine checks it, and so does each owner's device before it signs
the rotation, from the ceremony's terms. The text of an earlier version is not
taken for it: the waiting machine answers `update_needed`.

## The answer about an exchange (role `founding_status`)

`{"exchange_id", "expires_at", "identifier", "nonce", "role", "state"}`, signed
with the offer's backup signing key. `state` is one of `offered`, `prepared`,
`committed` (also while a commit is being finished), `expired` (also after a
cancellation) and `unknown`. `identifier` is the founded identity exactly when
`committed`; `expires_at` (UTC, RFC 3339, to the second) exactly when
`prepared`; each is the empty string otherwise. A device reads nothing from an
answer whose signature, exchange or nonce is not the ones it asked with.

## The offer binding (`IA-BOX-OFFER-V4`)

Blake3-256 over the ASCII label `IA-BOX-OFFER-V4`, then the offered key and the
backup signing key, each as its text preceded by its length in bytes as four bytes
big-endian; written as unpadded base64url. A sealed machine's attestation report
carries this value; the owner's device recomputes it from the offer before it
signs anything.

## The keys of an identity founded by an exchange

With *r* the identity's derivation index and a 32-byte founding salt:

- classical key *j*: SLIP-0010 Ed25519 child seed at `m/44'/0'/0'/r'/j'`;
- post-quantum next key *j*: child seed at `m/44'/0'/0'/r'/(7000001+j)'`;

every step hardened. Each 32-byte child seed is replaced by HMAC-SHA-256 keyed
by the salt over it, and the key is made from the result as from any child seed:
Ed25519 for a classical key (written in CESR under `D`), ML-DSA-65 for a
post-quantum key (committed to as Blake3-256 over its qb64 text under `2AAE`,
written under `E`). Classical key 0 is the key the machine offers and the
founding lists first; the founding's next keys are the owner's, never these. An
identity with no salt derives as before:
classical key *j* at `m/44'/0'/0'/index'/j'` and post-quantum key *j* at
`m/44'/0'/0'/7000001'/j'`, both unsalted.

The independent check rebuilds the classical keys, the commitment and every
salted seed; it does not rebuild ML-DSA-65 key generation, so the post-quantum
digests are checked by the Go tests only.

## The key the machine's backups are sealed to (ADR-029 Amendment 11, ADR-089 Amendment 1)

Each key in `backup_seal_public_keys_b64` is the X25519 public key of the owner
identity the owner seal names, never the owner's own key.

An owner identity is made from a draw (the key derivation contract's purpose
8): it has 32 random bytes, and its key is `keyderivation.MachineOwnerSealKey`
of the owner's root and those bytes (`../key-derivation/key-derivation.md`).
The request sends the bytes beside the key, in `backup_seal_owner_bytes_b64`:
one entry for each key, in its order, each exactly 32 bytes in standard base64
with padding, no two the same. A machine refuses a request with no key, or with a key that
has no bytes (400, code `update_needed`, ADR-030 Amendment 8), and one with more than 64 keys, a key
nothing can be sealed to, or owner bytes that do not go with its keys (400). Nothing is changed by either.
The machine writes each key's bytes in the sealed slot it seals to that key
(`owner_bytes_b64`, an archive of `format_version` 2), so a restore from the
recovery phrase alone makes the key from the bytes in the slot, one derivation
per slot that carries bytes, and nothing is searched. A restore refuses an
archive with more than 64 sealed slots before it tries any.

A key made at a derivation index, as owner identities were before ADR-029
Amendment 11, is not supported: no released adopter depends on one.

The same keys open the owner recovery slot of a machine's sealed disk: the
machine seals that slot's secret to each key in `backup_seal_public_keys_b64`,
and, once its owners change, to the keys its backups are then sealed to
(ADR-029 Amendment 15).
The record is `identity-agent-owner-recovery-v2`, and every entry carries 32
bytes in `owner_bytes_b64`: its owner identity's, or random bytes for padding,
so entries stay alike. Nothing in this repository opens that slot yet.

The key made from bytes is in the key derivation contract's vectors. An
implementation that derives it checks its keys against those vectors.
