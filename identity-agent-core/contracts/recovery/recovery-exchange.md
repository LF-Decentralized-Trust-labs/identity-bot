# A restore by an owner's approval: what is signed, what the hardware vouches for, and how the content key travels (ADR-029 Amendment 6, ADR-034 Amendment 3)

An Identity Agent with owners is restored onto a new machine by an exchange
between three parties: the new machine, a computer that only carries messages,
and the owner's device. The device opens its own slot of the archive and sends
the content key, sealed by HPKE, to a key the machine's attestation covers,
with an approval signed by the owner identity. This document is the whole of
what another implementation needs to write and check every text, digest and
sealed key in that exchange.

Below, **M** is the identity being restored and **X** the owner identity that
owns it (ADR-087).

Worked examples are produced with the code and listed under "Test vectors" at
the end. Until they exist this document is the specification they are checked
against.

## Encodings

- **Text.** Every signed text is in the one form of
  `../founding/founding-exchange.md`, "The one form of every text": one JSON
  object whose every value is a string, keys sorted, no whitespace, with that
  document's escaping rules. Each carries a `role`.
- **Signatures by an owner identity** are Ed25519 over the text's UTF-8 bytes,
  by the key X's own log puts in force, written in CESR under `0B`.
- **Digests** are Blake3-256, written in CESR under `E` (qb64), unless a
  field's description says otherwise.
- **`_b64` fields** are standard base64 with padding (RFC 4648 section 4).
- **The exchange identifier** is 32 random bytes as unpadded base64url, as a
  founding's is.
- **Times** are UTC, RFC 3339, to the second (`2026-11-30T12:00:00Z`).
- **`kel_sn`** is a sequence number in lowercase hex without leading zeros, as
  KERI writes `s`.

## The archive header's added fields

An Identity Agent with owners writes these five fields in the clear header
(`../backup-format/iab-format.schema.json`; the manifest of
`../../../docs/iab-archive-format.md`). All are absent from an archive written
before ADR-029 Amendment 6; such an archive is not restored by this exchange.

| Field | Value |
|---|---|
| `kel_sn` | the sequence number of the latest event of M's key log when the archive was made |
| `kel_said` | that event's digest (its `d`) |
| `ciphertext_digest_qb64` | Blake3-256 of the ciphertext: every byte of the file after the manifest |
| `content_key_commitment_b64` | HMAC-SHA256 keyed by the 32-byte content key over the ASCII bytes `identity-agent-backup-content-key-commitment-v1` |
| `identity_sigs` | a JSON array of M's signatures over the archive text below, each a CESR indexed Ed25519 signature (code `A`, index of the key in the establishment event in force at `kel_sn`), enough to meet that event's signing threshold |

**Order of writing.** The writer computes the ciphertext, its digest and the
commitment, signs the archive text as M, puts the signatures in the header, and
only then makes the writer's mark (`auth_tag_b64`) over the header and the
ciphertext, as the mark is made today. The mark therefore covers
`identity_sigs`.

### The archive text (role `archive_of_identity`)

`{"ciphertext_digest","complete","content_key_commitment_b64","created_at","identifier","kel_said","kel_sn","role"}`

| Field | From the header |
|---|---|
| `ciphertext_digest` | `ciphertext_digest_qb64` |
| `complete` | `true` when `snapshot_type` is `full` and `self_sufficient` is true, otherwise `false` |
| `content_key_commitment_b64` | `content_key_commitment_b64` |
| `created_at` | `created_at` |
| `identifier` | `identity_aid` |
| `kel_said`, `kel_sn` | the same fields |
| `role` | `archive_of_identity` |

A reader rebuilds this text from the header alone, so the owner's device checks
M's signatures without the ciphertext.

### What this exchange restores

An archive is eligible only when all of these hold, read from its header: the
five fields above are present; `complete` is `true`; every key slot is
`sealed_x25519_v1`; `slot_policy` is `or`; `and_wrapped_bek_b64` and
`bootstrap_b64` are absent. A split archive or one with a passphrase layer is
refused (`archive_needs_more_than_an_owner`).

## The header digest

`header_digest` is Blake3-256 of the manifest's bytes exactly as they appear
in the file (the bytes after the four-byte length and before the ciphertext).
The manifest must already be in the form the writer produces; a reader refuses
one that is not (`header_not_canonical`).

## The machine's offer

`POST /api/restore/begin` with `{"claim_token","archive_b64"}`, accepted only
while the machine holds the restore expectation that token belongs to (ADR-034
Amendment 3). The answer, also served by `GET /api/restore/exchanges/{id}/offer`:

| Field | Value |
|---|---|
| `exchange_id` | minted at begin |
| `purpose` | `restore_identity` or `backup_check`, as the machine was told |
| `expires_at` | 15 minutes after begin |
| `header_b64` | the manifest bytes, as hashed into `header_digest` |
| `header_digest` | as above |
| `restore_public_key_b64` | a fresh X25519 public key, 32 bytes, made for this exchange |
| `backup_signing_key` | the machine's Ed25519 backup signing key, 32 bytes, as a founding offer carries it |
| `attestation` | the SEV-SNP report, standard base64; absent on a machine that cannot produce one |
| `attestation_binding` | the restore binding below |
| `identifier_kel` | a copy of M's key log as the carrier supplied it, a starting point only |

### The restore binding (`IA-BOX-RESTORE-V1`)

Blake3-256 over the ASCII label `IA-BOX-RESTORE-V1`, then `exchange_id`,
`purpose`, `restore_public_key_b64`, `backup_signing_key`, `header_digest` and
`expires_at`, each as its text preceded by its length in bytes as four bytes
big-endian; written as unpadded base64url. The report's 64-byte report data is
Blake3-256 of the ASCII `IA-SNP-BIND-V1`, a line feed, and the binding's text,
followed by 32 zero bytes, as at founding.

### The number both screens show

Decode the binding to its 32 bytes. Read the first four as an unsigned
big-endian integer, take it modulo 1,000,000, and write it as six decimal
digits with leading zeros. The carrier and the owner's device both show it.

### The code the carrier shows

`identity-agent://restore?at=<the machine's base URL, percent-encoded>&x=<exchange_id>`
in the protocol's neutral scheme (ADR-041). It carries nothing that decides
anything; the device fetches the offer from the address it names.

## The content key, sealed (HPKE)

RFC 9180, mode `mode_base`, with:

- KEM `DHKEM(X25519, HKDF-SHA256)` (`0x0020`);
- KDF `HKDF-SHA256` (`0x0001`);
- AEAD `AES-256-GCM` (`0x0002`);
- `pkR`: the offer's `restore_public_key_b64`;
- `info`: the ASCII bytes `identity-agent-restore-content-key-v1`;
- `aad`: the 32 raw bytes of Blake3-256 over the approval text below with
  `sealed_key_digest` set to the empty string;
- plaintext: the 32-byte content key; one single-shot seal.

`sealed_key_b64` is `enc` (32 bytes) followed by the ciphertext with its tag
(48 bytes), 80 bytes in all. `sealed_key_digest` is Blake3-256 of those 80 bytes.

## The approval (role `restore_identity` or `backup_check`)

`{"backup_signing_key","ciphertext_digest","exchange_id","expires_at","header_digest","identifier","kel_said","kel_sn","measurement","owner_aid","restore_public_key_b64","role","sealed_key_digest","witnessed_said","witnessed_sn"}`

| Field | From |
|---|---|
| `backup_signing_key`, `exchange_id`, `expires_at`, `header_digest`, `restore_public_key_b64` | the offer |
| `ciphertext_digest`, `identifier`, `kel_said`, `kel_sn` | the header (`ciphertext_digest_qb64`, `identity_aid`) |
| `measurement` | lowercase hex of the measurement in the report the device checked |
| `owner_aid` | X |
| `role` | the offer's `purpose` |
| `sealed_key_digest` | as above |
| `witnessed_said`, `witnessed_sn` | the digest and sequence number of the latest event of M's log as the device read it from M's witnesses |

`POST /api/restore/approve` carries:

```json
{"exchange_id": "…",
 "approvals": [{"text": "<the approval text, exactly as signed>",
                "signature": "0B…",
                "owner_kel": [ … X's key log … ],
                "sealed_key_b64": "…"}],
 "identifier_kel": [ … M's key log as the device read it … ]}
```

`approvals` holds exactly one entry today. A text is read only if encoding it
again in the one form gives the same bytes.

## The decline (role `decline_restore`)

`{"code","exchange_id","owner_aid","role"}`, signed by X and sent to
`POST /api/restore/decline`. `code` is one of the device's refusal codes below,
or `declined` when the person chose not to approve. It ends the exchange as
refused with that code.

## Cancel

`POST /api/restore/cancel` with `{"claim_token","exchange_id"}`, before an
approval is accepted. After that, a restore that has begun importing is
abandoned by its owner (ADR-050 Amendment 2), and a check run is not cancelled.

## The answer about an exchange (role `restore_status`)

`GET /api/restore/exchanges/{id}?nonce=<the asker's fresh random value>`
answers `{"answer": <text>, "signature": "0B…"}`, as a founding's status does, the text being

`{"code","exchange_id","identifier","nonce","role","state"}`

| `state` | Meaning |
|---|---|
| `offered` | begun, waiting for an approval |
| `opening` | an approval was accepted; checking and decrypting, nothing written |
| `restoring` | the import has begun (`restore_identity`) |
| `live` | restored, rotated, receipted and answering as M |
| `passed` | a check run restored, checked and wiped (`backup_check`) |
| `refused` | ended with the reason in `code`; nothing is running, and what was opened is wiped |
| `expired` | not approved in time, or cancelled |
| `unknown` | an identifier the machine does not hold |

`identifier` is M for every state but `unknown`; `code` is empty unless
`refused`. The text is signed with the machine's backup signing key: the
offer's key until the restored root seed is written, and from `restoring` on the
key that seed derives, which is the header's `writer_key_b64`. A device accepts
either and reads nothing from an answer whose signature, exchange or nonce is
not the ones it asked with.

## What each party checks, in order

### The owner's device, before it releases anything

1. The archive is eligible (above), and its header canonical.
2. It holds X for M, X is not given up for another Identity Agent, and both
   logs say X owns M (`../owned/owned.md`); with no record, X is found as
   ADR-087's "The way out" says.
3. For `restore_identity`: the address it holds for M does not prove M's key
   in force (ADR-087 decision 5).
4. M's log from M's witnesses verifies, holds `kel_said` at `kel_sn`, and M's
   signatures over the archive text meet the threshold of the keys in force
   there; where it recorded the machine's backup signing key, the header's
   `writer_key_b64` equals it; no establishment event after `kel_sn` names
   owners. Later events are shown to the person as an older backup.
5. The offer's report: report data equals the restore binding's, debugging off
   (a development build may allow it), measurement accepted, AMD chain valid,
   in that order.
6. `expires_at` is in the future and no more than 15 minutes ahead.
7. The owner seal key of X (ADR-029 Amendment 5) opens a slot, and the key it
   gives matches `content_key_commitment_b64`.
8. The person approves.

### The new machine, before it opens anything

1. The exchange is held, `offered` and not expired; `role` equals `purpose`.
2. Every field of the approval text that the machine knows itself equals its
   own value: `backup_signing_key`, `ciphertext_digest`, `exchange_id`,
   `expires_at`, `header_digest`, `identifier`, `kel_said`, `kel_sn`,
   `measurement`, `restore_public_key_b64`.
3. `owner_aid` is the owner identity the expectation names; X's log verifies;
   the signature checks.
4. M's log as M's witnesses hold it verifies, holds `kel_said` at `kel_sn`, M's
   signatures over the archive text check, X owns M (`../owned/owned.md`, at
   least `owned_anchored`), no establishment event after `kel_sn` names owners,
   and the witnesses hold no event beyond `witnessed_sn`.
5. Blake3 of the ciphertext is `ciphertext_digest_qb64`; the writer's mark
   checks with `writer_key_b64`; Blake3 of the sealed key is
   `sealed_key_digest`; HPKE opens it; the key matches the commitment.

### The new machine, after decrypting and before writing

The sections match their digests; the archive restores M; its key log is M's
witnessed log up to `kel_sn`; the backup signing key its root seed derives is
`writer_key_b64`; the keys of M's witnessed tip derive from that seed through
M's founding salt; the archive carries `backup_seal_keys`. Then the restore of
ADR-029 Amendment 4 runs. A check run stops before writing anything durable,
wipes, and answers `passed`.

## Refusal codes

Stable strings. A screen words them; nobody parses a sentence.

| Code | Given by | Means |
|---|---|---|
| `archive_not_eligible` | device, machine | the header lacks an added field, or the archive is not complete |
| `archive_needs_more_than_an_owner` | device, machine | split across holders, a passphrase layer, a slot not sealed to an owner, or a policy other than `or` |
| `header_not_canonical` | device, machine | the manifest is not in the writer's form |
| `not_an_owner` | device | this device holds no owner identity that owns M |
| `owner_identity_given_up` | device | the owner identity it holds for M was given up |
| `still_running` | device | M's address proved M's key in force |
| `witnesses_unreachable` | device, machine | M's witnesses did not answer in enough number; a wait, retried |
| `archive_not_in_log` | device, machine | `kel_said` is not M's event at `kel_sn` |
| `identity_signature_invalid` | device, machine | M's signatures over the archive text do not check |
| `ownership_changed` | device, machine | an establishment event after `kel_sn` names owners |
| `writer_key_mismatch` | device | the header's writer key is not the one recorded for M |
| `attestation_missing` | device | no report, on a build that requires one |
| `attestation_binding_mismatch` | device | the report covers another binding |
| `debug_allowed` | device | the machine was started with debugging allowed |
| `measurement_not_accepted` | device | software the device has not accepted |
| `attestation_chain_invalid` | device | the report was not signed by the AMD part it names |
| `attestation_chain_unavailable` | device | AMD's service did not answer; a wait, retried |
| `offer_expired` | device, machine | past `expires_at`, or further ahead than 15 minutes |
| `cannot_open` | device | no owner seal key of X opens a slot |
| `content_key_mismatch` | device, machine | the opened key does not match the commitment |
| `declined` | device | the person did not approve |
| `exchange_unknown` | machine | no such exchange |
| `wrong_purpose` | machine | the approval's role is not the purpose the machine was told |
| `text_mismatch` | machine | a field of the approval text differs from the machine's own value, or the text is not in the one form |
| `not_the_expected_owner` | machine | the approval is not by the owner identity the expectation names |
| `owner_log_invalid` | machine | X's log does not verify |
| `signature_invalid` | machine | X's signature does not check |
| `not_owned` | machine | the two logs do not show X owns M |
| `log_moved_since_approval` | machine | M's witnesses hold an event beyond `witnessed_sn` |
| `ciphertext_mismatch` | machine | the ciphertext's digest, or the writer's mark, does not check |
| `sealed_key_mismatch` | machine | the sealed key's digest is not the one signed, or HPKE does not open it |
| `archive_damaged` | machine | a section does not match its digest, or cannot be read |
| `not_this_identity` | machine | the archive restores an identity other than M, or a key log other than M's witnessed log |
| `writer_key_not_derived` | machine | the archive's root seed does not derive `writer_key_b64` |
| `backup_too_old` | machine | the keys of M's witnessed tip do not derive from the archive's seed |
| `duplicity` | machine | M's witnesses hold two histories |
| `no_room` | machine | not enough free space to decrypt and check |
| `restore_by_approval_only` | machine | a recovery phrase was offered for an eligible archive, on any phrase route |

## Test vectors

To be produced with the code, in `../../server/recovery-exchange-vectors.json`
and `../../backup/testdata/archive-of-identity-vectors.json`, from published
seeds as `../README.md` describes, and checked independently by
`../check_recovery_exchange_vectors.py`, which needs the `blake3` and
`cryptography` modules and implements HPKE from RFC 9180 itself.

| Vector | What it pins |
|---|---|
| `archive_text` | header fields to the archive text's bytes and M's indexed signatures, for a full archive and for a delta (`complete` is `false`) |
| `archive_text_refused` | a signature by a key not in force at `kel_sn`; `kel_said` not at `kel_sn`; below the signing threshold; a changed commitment |
| `content_key_commitment` | a content key to its commitment |
| `header_and_ciphertext_digest` | a small archive's file bytes to `header_digest` and `ciphertext_digest_qb64` |
| `writer_mark_covers_identity_sigs` | an archive whose mark checks, and the same with one signature in `identity_sigs` changed, whose mark does not |
| `eligibility` | an eligible header, and one refused for each rule: a missing added field, a delta, a seed slot, a passphrase slot, `slot_policy` `and`, a `bootstrap_b64`, a non-canonical manifest |
| `restore_binding` | offer fields to the binding, the 64-byte report data and the six-digit number, once for each purpose |
| `hpke_seal` | a restore key pair and a fixed `ikmE` (RFC 9180 `DeriveKeyPair`) to `enc`, the ciphertext, `sealed_key_b64` and its digest; opening it; and a refusal under a changed `aad` |
| `approval_text` | fields to the text's bytes and X's signature, for `restore_identity` and for `backup_check` |
| `decline_text` | fields to the text's bytes and signature |
| `restore_status` | every state's text and signature, under the offer's key and under the restored key |
| `machine_refusals` | an honest approval, and one differing in one thing for each machine refusal code that a vector can show |
| `device_refusals` | for each device refusal that does not need the network, the inputs and the code |
| `phrase_refused` | an eligible archive offered with a recovery phrase (`restore_by_approval_only`), and an archive without the added fields that the phrase still opens |
| `two_purposes` | a `backup_check` approval refused by a machine told `restore_identity`, and the reverse (`wrong_purpose`) |
