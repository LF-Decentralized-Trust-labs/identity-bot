# A restore by an owner's approval: what is signed, what the hardware vouches for, and how the content key travels (ADR-029 Amendment 6, ADR-034 Amendment 3)

An Identity Agent with owners is restored onto a new machine by an exchange
between three parties: the new machine, a computer that only carries messages
(the carrier), and the owner's device. The device opens its own slot of the
archive and sends the content key, sealed by HPKE, to a key the machine's
attestation covers, with an approval signed by the owner identity. This
document is the one place the exchange's texts, encodings, limits, ordered
checks and refusal codes are stated.

Below, **M** is the identity being restored and **X** the owner identity that
owns it (ADR-087).

Worked examples are produced with the code and listed under "Test vectors" at
the end. Until they exist this document is the specification they are checked
against.

## Encodings

- **Text.** Every signed text is in the one form of
  `../founding/founding-exchange.md`, "The one form of every text": one JSON
  object whose every value is a string, keys sorted, no whitespace, with that
  document's escaping rules. Each carries a `role`. A text is read only if
  encoding it again in the one form gives the same bytes.
- **Signatures by an identity** are CESR indexed signatures over the text's
  UTF-8 bytes, each indexed by its key's position in the establishment event
  in force, written as a JSON array of qb64 strings. X's approval carries
  signatures by X's keys that together meet X's signing threshold. M's archive
  carries one signature, by the writing machine's own key (below). The form of
  a signature follows its key's type (ADR-022). A production build today writes
  and accepts Ed25519 only, because the engine refuses a post-quantum key in an
  establishment event, so no key state lists one; when that lands, the indexed
  post-quantum form is the engine's own, and these texts are signed in it
  unchanged.
- **The machine's signatures** are Ed25519 by its backup signing key, written
  in CESR under `0B`, as a founding's status answer is.
- **Digests** are Blake3-256 in CESR under `E` (qb64), unless a field says
  otherwise.
- **`_b64` fields** are standard base64 with padding (RFC 4648 section 4).
- **Identifiers and nonces** (`exchange_id`, `attestation_nonce`, `nonce`) are
  32 random bytes as unpadded base64url.
- **Times** are UTC, RFC 3339, to the second (`2026-11-30T12:00:00Z`).
- **`kel_sn`, `witnessed_sn`** are sequence numbers in lowercase hex without
  leading zeros, as KERI writes `s`.
- **An origin** is scheme, host and port as RFC 6454 serialises it
  (`https://box.example:8443`, no path, no trailing slash).
- **A machine URL** is where a machine's restore routes are reached: its
  origin, then the path it is served under where several machines share one
  origin, or no path (`https://box.example:8443/a7Qm2xVb`). The path is one or
  more segments, each `/` then letters, digits, `-`, `_`, `.` or `~`, never `.`
  or `..`, with no trailing slash, query, fragment or percent-encoding
  (ADR-034 Amendment 4). Every route below is that URL followed by the route's
  own path.

## Limits

| What | Limit | Refusal |
|---|---|---|
| An archive uploaded at begin, read as a stream | 512 MiB | `archive_too_large` |
| Any other request body | 4 MiB | `request_too_large` |
| A key log carried in a request | 4096 events | `request_too_large` |
| Sealed slots in an eligible archive | 64 (ADR-029 Amendment 5) | `archive_needs_more_than_an_owner` |
| Approvals in one request | exactly 1 | `approvals_count` |
| An offer's life | 15 minutes from begin | `offer_expired` |

## The archive header

### Its one form

The header (manifest) is one JSON object, no whitespace, members in this
order, a member written only where the table says:

| # | Member | Written |
|---|---|---|
| 1 | `format_version` (number) | always |
| 2 | `created_at` | always |
| 3 | `identity_aid` | when not empty |
| 4 | `tiers` (array of strings) | always |
| 5 | `snapshot_type` | always |
| 6 | `sections` (array of `{"name","digest_blake3_qb64","size_plaintext"}` in that order) | always |
| 7 | `key_slots` (array, below) | always |
| 8 | `slot_policy` | always |
| 9 | `argon2_params` (`{"memory_kib","iterations","parallelism","salt_len"}`) | when present |
| 10 | `delta_state_digest_blake3_qb64` | when not empty |
| 11 | `self_sufficient` (boolean) | always |
| 12 | `external_pointers` (array of `{"domain","locator","key_ref","size_bytes","archived_at"}`, the last two when not zero or empty) | when not empty |
| 13 | `payload_nonce_b64` | always |
| 14 | `written_by` | when not empty; never in format version 3 |
| 15 | `writer_key_b64` | when not empty; never in format version 3 |
| 16 | `auth_tag_b64` | when not empty; never in format version 3 |
| 17 | `bootstrap_b64`, then `bootstrap_nonce_b64` | when not empty |
| 18 | `and_wrapped_bek_b64`, then `and_nonce_b64` | when not empty |
| 19 | `kel_sn`, `kel_said`, `ciphertext_digest_qb64`, `content_key_commitment_b64` | when not empty |
| 20 | `identity_sigs` (array of qb64 strings) | when not empty |

A key slot's members, in order: `type`; `policy` when not empty;
`wrapped_bek_b64`; `nonce_b64`; then, each when not empty or zero,
`argon2_salt_b64`, `guardian_group_aid`, `threshold_m`, `threshold_n`,
`ephemeral_pub_b64`. Numbers are integers in decimal, `true` and `false` are
lower case.

**Strings.** Each character is written as itself in UTF-8, except:

| Character | Written as |
|---|---|
| quotation mark | `\"` |
| reverse solidus | `\\` |
| U+0008 | `\b` |
| U+000C | `\f` |
| U+000A | `\n` |
| U+000D | `\r` |
| U+0009 | `\t` |
| any other character below U+0020 | `\u00` and two lower-case hex digits, such as `\u001f` |
| `<` | `\u003c` |
| `>` | `\u003e` |
| `&` | `\u0026` |
| U+2028 | `\u2028` |
| U+2029 | `\u2029` |

U+007F and every other character are written as themselves. This is what Go's
`encoding/json` writes at the release `go.mod` names (`go 1.25.0`; `\b` and
`\f` since Go 1.22). Text that is not valid UTF-8 is refused, never replaced.

**Arrays.** `tiers`, `sections` and `key_slots` are always written; an empty one
is written `[]`, never `null`. A header that carries the added fields below and
writes any of them as `null` is refused. An eligible archive always has all
three non-empty. A header without the added fields is read in either form, as
before.

A reader refuses a header with a duplicate member, a member this table does not
name, or bytes other than this form gives (`header_not_canonical`).

**Format versions.** Members 14 to 16 are the writer's mark of format versions
1 and 2. Since ADR-029 Amendment 14 every archive is written as version 3,
which says who wrote it by `identity_sigs` alone and never carries the mark: a
version 3 header with any of the three is refused (`header_not_canonical`). A
version 1 or 2 header that carries the added fields below is still read; its
mark is bytes the header keeps, so that it keeps its one form and the digest
M signed, and nothing checks them. A header of a version above 3 is refused
`archive_newer_than_this_software`, before its form is judged.

### Fields this exchange adds

All are absent from an archive written before ADR-029 Amendment 6. Since
Amendment 14 every archive carries them, whoever wrote it.

| Field | Value |
|---|---|
| `kel_sn`, `kel_said` | the place and digest (`d`) of the last event of the key log the archive itself carries |
| `ciphertext_digest_qb64` | Blake3-256 of the ciphertext: every byte of the file after the header |
| `content_key_commitment_b64` | HMAC-SHA256 keyed by the 32-byte content key over the ASCII bytes `identity-agent-backup-content-key-commitment-v1` |
| `identity_sigs` | one signature over the archive text, by the writing machine's own key, which is the key at index 0 of M's key state in force at `kel_sn` |

**The unsigned header** is the header in its one form with `auth_tag_b64` and
`identity_sigs` left out. `unsigned_header_digest` is its Blake3-256.

**Order of writing.** Encrypt; compute the ciphertext's digest and the
commitment; build the unsigned header; sign the archive text as M; put the
signature in `identity_sigs`. Nothing is added after it. (A version 1 or 2
archive then had its writer's mark made over the header and the ciphertext,
so its `auth_tag_b64` is the one member M's signature does not cover.)

### The archive text (role `archive_of_identity`)

`{"ciphertext_digest","complete","content_key_commitment_b64","created_at","identifier","kel_said","kel_sn","role","unsigned_header_digest"}`

`ciphertext_digest` is `ciphertext_digest_qb64`; `complete` is `true` when
`snapshot_type` is `full` and `self_sufficient` is true, else `false`;
`identifier` is `identity_aid`; the rest are the header's fields of the same
name and the digest above. A reader rebuilds it from the header alone, so a
device checks M's signature without the ciphertext, and M's signature covers
every slot, the policy and the format version. Signatures made by the keys in
force at `kel_sn` still verify after M rotates: they are judged against that
key state, read from M's log.

### Why one signature, by the machine's own key

M's signature is the writing machine's own key alone, never M's whole signing
threshold. After an ownership ceremony the owners' keys are in M's key state
beside the machine's, with every key required, and a daily backup cannot wait
for the owners to co-sign. The machine's key is at index 0 of every key state
in which it holds one: a founding by an exchange has one key, and an ownership
ceremony puts the identity's own key first. So the signature is at index 0,
and a reader tells the machine's key from the owners' by the key log alone.
What the signature proves is that the archive was made by the machine holding
M's own key at that point in M's history;
after decrypting, a restore checks that the archive's root seed derives that
very key. It does not prove that the owners agreed to this backup. They need
not: they approve the restore.

A machine whose key is not at index 0 of M's key state in force (M's keys were
handed to its owners, so it holds none) writes no archive at all: one without
M's signature is refused by every restore (ADR-029 Amendment 14). Its backup
status says so, `not_backed_up` with the code `cannot_sign_as_the_identity`.
Where its newest archive is complete and signed but not eligible (below),
`recovery_by_approval` reads `not eligible for recovery by approval:` and the
reason. Where the archive is eligible it reads `eligible`.

### Checked when made

Where the writer checks an archive at creation, before it is sent to a
destination or handed over as the owners' copy, it also checks: the header is
in its one form; the archive is eligible (below); M's signature verifies
against the machine's own key log at `kel_sn`; the commitment matches the
content key it still holds; the ciphertext's digest is right. An archive that
fails is not sent.

### What this exchange restores

An archive is **eligible** when, read from its header: every added field is
present; `complete` is `true`; every key slot is `sealed_x25519_v1`, at most
64; `slot_policy` is `or`; `and_wrapped_bek_b64` and `bootstrap_b64` are
absent. Otherwise `archive_not_eligible` (an added field missing, or not
complete) or `archive_needs_more_than_an_owner` (anything else).

**Phrase routes.** Every route that restores from a recovery phrase refuses an
eligible archive (`restore_by_approval_only`). This is policy, not
cryptography: the phrase still derives the owner seal key, and other software
can open the slot with it. An archive that is not eligible is not refused by
this rule.

A machine takes no restore by a recovery phrase at all: `POST
/api/recovery/verify`, `POST /api/recovery/start` and `POST
/api/recovery/sessions/{id}/activate` answer 409 with `code`
`the_owners_approve_this_restore` before they open anything, so an owner's
phrase, and any key it makes, never reaches a machine. Its identity is
restored by this exchange alone. A person's device answers the same for an
archive that carries a machine's own root seed, or whose key log names owners
in any establishment event: a phrase restores only its own person's identity.

`header_digest` is Blake3-256 of the header's bytes exactly as in the file
(after the four-byte length, before the ciphertext).

## The exchange's states

One exchange store holds foundings and restores, each exchange with its kind;
a machine holds one exchange at a time.

| `state` | Meaning | Moves to |
|---|---|---|
| `offered` | begun, waiting for an approval | `opening`, `expired`, `refused` (decline) |
| `opening` | a correctly signed approval by the expected owner identity was accepted; checking and decrypting, nothing of M written | `restoring`, `passed`, `refused` |
| `restoring` | the checks passed and the restore is under way (`restore_identity`); with a `code`, it was refused and the machine is still putting back what its import wrote | `awaiting_owners`, `live`, `refused` |
| `awaiting_owners` | `restoring`, and the machine holds the recovery rotation it made and signed until the owner's device signs it too (below). The exchange is kept as `restoring`; the answer says `awaiting_owners` while a rotation is held | `restoring`, `refused` |
| `live` | restored, rotated, receipted, answering as M | — |
| `passed` | a check run restored, checked and wiped (`backup_check`) | — |
| `refused` | ended; `code` says why; what was opened is wiped | — |
| `expired` | not approved in time, or cancelled | — |
| `unknown` | the machine holds no exchange with this identifier | — |

Only a correctly signed approval or decline by the expected owner identity
changes an `offered` exchange (or a cancel with the claim token). Any other
request is answered with a code and changes nothing. Approving an exchange
that is not `offered` is `already_approved_or_ended`.

## The machine's offer

**Begin.** `POST /api/restore/begin`, the claim token in the `X-Claim-Token`
header and the archive's bytes as the body, accepted only while the machine
holds the restore expectation that token belongs to (ADR-034 Amendment 3) and
no other exchange. The token, the machine's state and a declared length over
the cap are judged before any of the body is read; the body is read as it
streams, refused the moment it passes the cap. A begin while an exchange is
held is `exchange_in_progress`. What the machine holds is asked again once the
archive has arrived: one that holds an identity by then is
`machine_holds_an_identity`, and one that has answered a check
`check_machine_spent`. The machine
checks the header (one form, eligible), mints the exchange identifier, the
expiry and a fresh X25519 restore key held in memory only, and answers the
offer below without an attestation.

**Read.** `GET /api/restore/exchanges/{id}/offer?nonce=<attestation_nonce>`
returns the same offer with a report made now over the binding and that nonce.
It mints nothing: the same exchange always has the same restore key. The
machine attests at most 16 nonces for an exchange and answers a later read 429;
an approval naming a nonce it did not attest is `not_the_expected_owner`.

**What `machine_url` proves, and what it does not.** The device fetches the
offer itself, from that URL, with its own nonce, so a report that covers the
binding and the nonce proves the device reached a genuine machine running
accepted software, attested for this exchange, at that address, and that M's
new address will be there. It does not prove who set the machine up, or that
it is the machine the owner intended (ADR-029 Amendment 6, gap 1). The nonce
flow needs the device to reach the machine directly, not through the carrier: a
device that cannot reach the machine's URL cannot restore.

| Field | Value |
|---|---|
| `exchange_id`, `purpose`, `expires_at` | `purpose` is `restore_identity` or `backup_check`, as the machine was told |
| `machine_url` | the origin whoever set the machine up told it, followed by the path it told, if any, in the expectation (ADR-034 Amendments 3 and 4); a machine told no origin refuses begin |
| `header_b64`, `header_digest` | the header's bytes, and their digest |
| `restore_public_key_b64` | the X25519 restore key, 32 bytes |
| `backup_signing_key` | the machine's Ed25519 backup signing key, as a founding offer carries it |
| `attestation` | the SEV-SNP report, standard base64; on a read only |
| `attestation_binding` | the restore binding |

### The restore binding (`IA-BOX-RESTORE-V1`)

Blake3-256 over the ASCII label `IA-BOX-RESTORE-V1`, then `exchange_id`,
`purpose`, `machine_url`, `restore_public_key_b64`, `backup_signing_key`,
`header_digest` and `expires_at`, each as its text preceded by its length in
bytes as four bytes big-endian; written as unpadded base64url. The label is
unchanged since the third field was the machine's origin: a machine with no
path gives the same string, and each field's length is bound, so the URL
needs no new label. The report's
64-byte report data is Blake3-256 of the ASCII `IA-SNP-BIND-V1`, a line feed,
the binding's text, a line feed and `attestation_nonce`, followed by 32 zero
bytes.

### The number both screens show

Decode the binding to its 32 bytes; read the first four as an unsigned
big-endian integer; take it modulo 1,000,000; write six decimal digits with
leading zeros. **Its limit:** it shows the two screens are looking at the same
exchange. It does not authenticate the machine: a machine somebody else set up
shows a matching number of its own.

### The code the carrier shows

`identity-agent://restore?at=<machine_url, percent-encoded>&x=<exchange_id>`
(ADR-041). The device fetches the offer from that URL and refuses an offer
whose `machine_url` differs (`origin_mismatch`).

## The content key, sealed (HPKE)

RFC 9180, `mode_base`: KEM `DHKEM(X25519, HKDF-SHA256)` (`0x0020`), KDF
`HKDF-SHA256` (`0x0001`), AEAD `AES-256-GCM` (`0x0002`); `pkR` the restore key;
`info` the ASCII bytes `identity-agent-restore-content-key-v1`; plaintext the
32-byte content key; one single-shot seal.

**`aad`** is the UTF-8 bytes of the one-form text
`{"exchange_id","header_digest","owner_aid","restore_public_key_b64","role"}`
with `role` `restore_content_key`. Every value is known to both sides before
anything is sealed, and nothing in it depends on the seal or the approval.

`sealed_key_b64` is `enc` (32 bytes) then the ciphertext with its tag (48), 80
bytes. `sealed_key_digest` is Blake3-256 of those 80 bytes. The machine opens
with the `aad` it builds itself from its own values and the approval's
`owner_aid`; any failure, including a public key RFC 9180 rejects or an
all-zero shared secret, is `sealed_key_mismatch`.

## The approval (role `restore_identity` or `backup_check`)

`{"attestation_nonce","backup_signing_key","ciphertext_digest","exchange_id","expires_at","header_digest","identifier","kel_said","kel_sn","machine_url","measurement","owner_aid","restore_public_key_b64","role","sealed_key_digest","witnessed_said","witnessed_sn"}`

A `restore_identity` approval of an identity whose owners name its keys
(ADR-087 Amendment 6) carries three more members, in their place in the one
form: `owner_key`, the owner's key the recovery rotation reveals, and
`owner_next_digest` and `owner_next_post_quantum_digest`, the digests of the
owner's new pair. They are all present and not empty, or all absent; a text
that carries one empty, or only some, or carries any in a `backup_check`, is
`text_mismatch`.

| Field | Machine supplies its own value, and the text must equal it | Machine takes it from the approval, then checks |
|---|---|---|
| `backup_signing_key`, `exchange_id`, `expires_at`, `header_digest`, `machine_url`, `restore_public_key_b64` | its offer | |
| `ciphertext_digest`, `identifier`, `kel_said`, `kel_sn` | its header (`ciphertext_digest_qb64`, `identity_aid`) | |
| `measurement` | lowercase hex of its own report's measurement | |
| `role` | its `purpose` | |
| `owner_aid` | | equals the owner identity its expectation names |
| `attestation_nonce` | | one it attested for this exchange |
| `witnessed_said`, `witnessed_sn` | | equal the tip of M's log it reads itself from M's witnesses (`restore_identity`); are on that log (`backup_check`) |
| `sealed_key_digest` | | equals Blake3-256 of the sealed key received |
| `owner_key`, `owner_next_digest`, `owner_next_post_quantum_digest` | | `restore_identity` of an identity whose owners name its keys: present, and the digest of `owner_key` is the classical next-key digest that owner committed to in M's newest establishment event; of any other identity: absent (`owner_key_not_committed`) |

`POST /api/restore/approve`:

```json
{"exchange_id": "…",
 "approvals": [{"text": "<the approval text, exactly as signed>",
                "signatures": ["…"],
                "owner_kel": [ … X's key log … ],
                "sealed_key_b64": "…"}]}
```

The carried `owner_kel` is a starting point. M's log is never taken from a
request: the machine reads it from M's witnesses.

## The decline (role `decline_restore`)

`{"code","exchange_id","owner_aid","role"}`, sent to `POST /api/restore/decline`
as `{"text","signatures","owner_kel"}`. `code` is a device refusal code below,
or `declined`. Checked as an approval's signatures are; it ends an `offered`
exchange as `refused` with that code. It names its exchange, so it cannot end
another.

## Cancel

`POST /api/restore/cancel` with `{"claim_token","exchange_id"}` ends an
`offered` exchange as `expired`. A restore past `opening` is not cancelled:
once importing it is abandoned by its owner (ADR-050 Amendment 2). A check run
is never cancelled.

## The answer about an exchange (role `restore_status`)

`GET /api/restore/exchanges/{id}?nonce=<fresh>` answers
`{"answer": <text>, "signature": "0B…"}`, the text being
`{"code","exchange_id","identifier","nonce","role","state"}`. `identifier` is
M for every state but `unknown`, where the machine holds no exchange with that
exchange identifier and it is empty; `code` is empty unless `refused`, or
`witnesses_unreachable` while `opening` or `restoring` waits for witnesses, or,
while `restoring`, the code a restore was refused with while the machine puts
back what its import wrote; `awaiting_owners` carries none. The machine
signs with the backup signing key its offer was attested with, keeping that
key with the exchange, on its sealed volume so it survives a restart, after the
import replaces the seed it came from; never with a key the restored seed
derives. The key is erased when the exchange ends, unless it ends `live`, since
then the seed it came from has been replaced; otherwise that seed is still the
machine's, or has been put back, and later answers are signed with the same
key derived again. A device reads nothing from an answer
whose signature, exchange or nonce is not the ones it asked with. `live` is
believed only once the new address proves M's key (ADR-087 decision 5).

## The owner's device, in order

It stops at the first failure and releases nothing before step 9.

1. **The header:** one form, eligible, ADR-029 Amendment 5's slot bound.
2. **The offer and the machine,** before anything about M is asked of anybody:
   the offer's `machine_url` is the code's; `expires_at` is ahead and at most
   15 minutes; the report data is the binding's with this device's fresh nonce;
   debugging is off in a production build (`debug_allowed`), and the debug
   marker is set in a development build (`launched_as_production`); the
   report's launch policy, the whole 64-bit value, is one the build accepts
   and the report names no migration agent
   (`launch_settings_not_accepted`: the measurement does not cover how a
   machine was launched, and the accepted values are in
   `secureenclave/launch-settings-vectors.json`. A launcher that asks for
   something stricter, such as SMT off or a single socket, is refused too
   until its value is added: accepted by design); the
   measurement is accepted (a development build goes on at an unlisted
   measurement only where the report chains to the hardware vendor and carries
   the debug marker, and says so in its consent answer,
   `measurement_not_checked`; ADR-043 Amendment 1); the report's reported TCB
   meets the minimum (below); and last the AMD signature chain is valid
   (`attestation_chain_invalid`, or `attestation_chain_unavailable`, a wait).
   A production build so refuses a development attestation, as
   `debug_allowed`. A development build also accepts a report signed by the
   development attestation root, only at the development measurement. The
   chain is checked last, as at founding: it is
   the only step that goes to the network, and comparing fields of a report not
   yet known to be genuine decides nothing, since every one of those
   comparisons is a refusal and none is an acceptance until the chain passes.

   **The minimum TCB.** A measurement says which software was launched, not
   which firmware it runs on. The device's policy carries, beside each accepted
   measurement in the signed measurement list it already trusts (ADR-076,
   ADR-078), a `minimum_reported_tcb` of four security version numbers:
   `bootloader`, `tee`, `snp` and `microcode`, as the SEV-SNP report's
   REPORTED_TCB field holds them. A report below the minimum in any of the four
   is `tcb_below_minimum`. The publisher raises the minimum by issuing the next
   signed list. A production device refuses a restore when the list carries no
   minimum for the measurement (`tcb_policy_missing`); a development build
   goes on and says so in its consent answer (`firmware_not_checked`).
3. **Ownership:** it holds X for M and X is not given up for another Identity
   Agent, or it finds X as ADR-087's "The way out" does; both logs say X owns M
   (`../owned/owned.md`).
4. **M's log, from M's witnesses,** starting from M's inception as this device
   checked it at founding (with no such record, `not_an_owner`): it verifies; `kel_said` is at `kel_sn`; M's
   one signature over the archive text is at index 0 and checks under the key at
   index 0 of the key state in force there, the machine's own; the machine
   also checks, after decrypting, that the archive's seed derives it (its
   step 8); no establishment event after `kel_sn` names other owners than the
   log up to `kel_sn` does, in the same order (`ownership_changed`). Its tip becomes
   `witnessed_sn` and `witnessed_said`. Without enough witnesses answering it
   waits (`witnesses_unreachable`). For `restore_identity`, the key state at the
   tip must name at least one witness (`no_witnesses`). Where M's owners name
   its keys (its newest establishment event lists the machine's key, then one
   key for each owner it names, and its next keys are the owners' pairs
   alone), X must be one of them (`other_owners_must_sign`). Where X meets the
   owners' next threshold alone, the approval names X's part of the recovery
   rotation:
   `owner_key` is X's owner key of the generation M's log committed to, and
   the two digests are those of X's next pair. Where X does not, the approval
   names no owner key, and the owners' ceremony X opens makes the rotation
   (below). Any other key state must hold exactly one key
   (`more_than_one_key`). The machine checks the same at its step 6.
5. **The writer:** nothing more. M's signature in step 4 is all that says who
   wrote the archive (ADR-029 Amendment 14), and the device keeps no record of
   a key to compare. It says nothing about the new machine.
6. **M still running** (`restore_identity`): the address it holds for M proves
   M's key in force (`still_running`). With no address it says so in the consent
   answer (`running_not_checked`), and the person must say M is stopped: the
   approval then carries `"identity_stopped": true`, or the device refuses it
   (`stop_not_confirmed`).
7. **It can open:** the owner seal key of X opens a slot and the key matches the
   commitment (`cannot_open`, `content_key_mismatch`). The key stays in memory
   and is wiped if the person does not approve.
8. **The person approves,** shown:
   - what this is: "a restore that moves the identity to this machine" or "a
     check that restores a copy and wipes it";
   - the identity, by the name the device holds;
   - the archive's date and age; whether M's log changed after it, and when;
     whether the device has seen a newer archive of M. It records an
     archive's `created_at` only once the machine has answered `live` or
     `passed` for it, or the owner saved it as the owners' copy, never on an
     offer alone: a forged archive dated in the future would otherwise make
     every real archive look older;
   - where the machine is (`machine_url`) and that its software and firmware
     are accepted, and, for `restore_identity`, in these words or their
     equivalent: "Only continue if you set up this machine yourself just now.
     Your phone checks that the machine is genuine; it cannot tell a machine
     you rented from one somebody else rented.";
   - the six-digit number.
9. **It seals and signs,** and posts the approval. It keeps what it approved,
   public values only (the exchange, M, X, the machine URL, the attested backup
   signing key, the archive's date, the measurement and whether the report was
   a development one), on its own store, so it asks what became of the exchange
   after it restarts too. On a refusal after step 3
   passed, it posts a decline with the code, signed by X. Where it holds no owner
   identity for M (`not_an_owner`, `owner_identity_given_up`), or refused before
   step 3, it sends nothing, and the exchange expires.

## The new machine, in order

On approve. Steps 1 to 4 need no network; a failure in steps 1 to 5 answers
a code and leaves the exchange `offered`.

1. Sizes within the limits; the exchange exists and is `offered`; not past
   `expires_at`.
2. Exactly one approval; its text is in the one form; every field the machine
   supplies equals its own value.
3. `owner_aid` is the owner identity the expectation names; `attestation_nonce`
   is one it attested for this exchange.
4. The signatures meet X's threshold under the key state of the carried X log,
   which verifies. The sealed key has the digest the approval names
   (`sealed_key_mismatch`).
5. X's log as X's witnesses hold it, where X names witnesses, is the carried
   log or extends it and puts the same keys in force; otherwise it is judged as
   ADR-087 decision 4 says. Now the exchange moves to `opening`; every later
   failure ends it `refused`, except that witnesses not answering is a wait,
   not a failure: the exchange stays `opening` with `code`
   `witnesses_unreachable`, the machine asks again, and it is refused only if
   they have not answered 24 hours after the approval, as the restore of
   ADR-029 Amendment 4 waits. A restart during that wait ends it, since the
   content key is held in memory only.
6. After decrypting (step 7), M's log, read by the machine from M's witnesses,
   the archive's own log the starting point that names them: verifies; `kel_said` at
   `kel_sn`; M's one signature over the archive text is at index 0 and checks
   under the key at index 0 of the key state in force there; X owns M, at least
   `owned_anchored`; no establishment event after `kel_sn` names other owners; its
   tip equals (`witnessed_sn`, `witnessed_said`) for `restore_identity`, or
   holds that event for `backup_check`. For `restore_identity`, where M's
   owners name its keys and X meets the owners' next threshold alone, the
   approval's `owner_key` opens the digest X committed to; where X does not,
   the approval names no owner key (`owner_key_not_committed` either way).
7. The ciphertext's digest; HPKE opens the sealed key with the machine's own
   `aad`; the key matches the commitment.
8. After decrypting, before writing: the sections match their digests; the
   archive restores M; its key log is M's witnessed log up to `kel_sn`; its root
   seed derives the key that made `identity_sigs` (at its
   generation at `kel_sn`), and the keys of M's witnessed tip, through M's
   founding salt; it carries `backup_seal_keys`; on a sealed volume, free
   space of at least 64 MiB plus the larger of twice the archive's identity
   database and its activity log once (`no_room`), and neither of the two changed
   by a newer version of the software (`archive_newer_than_this_software`).

Then, for `restore_identity`, a machine that holds an identity by now is
refused (`machine_holds_an_identity`) and what it holds is left alone.
Otherwise ADR-029 Amendment 4's restore runs and the exchange is `restoring`,
the approval kept with it. Its recovery rotation is made with `witnessed_said`
as its prior event, or the restore is refused (`log_not_as_approved`), and with
a key the archive's seed derives here, or it is refused
(`seed_does_not_match_log`). Between the import and the rotation's receipts the
machine proves no key as M (`GET /api/identity/proof` answers 503), publishes
no address and takes no backup. Before it answers `live` it checks what that
says: it holds M and M's key, M's log holds the rotation made from
`witnessed_said`, and M's witnesses hold it with receipts. Then it publishes
its address signed by M, answers `live`, and only then makes a new archive
sealed to the owners, so no copy of the exchange is in it. A restore imports no
exchange that was live where the archive was made.

**Where M's owners name its keys, the owner signs the recovery rotation.**
The owners alone change such an identity's keys (ADR-087 Amendment 6), so the
machine's signature alone does not make M's recovery rotation. It prepares a rotation from
`witnessed_said` that lists its own new key, then one key per owner M names,
in the same order: X's `owner_key`, and for every other owner the key the log
lists for it, carried forward. Its signing threshold gives the machine `"1"`
and every owner `"0"`; its next keys are the owners' pairs in that order,
X's being the approval's two digests and every other owner's the pair the
log lists for it; its next threshold is the owners' threshold in force,
written as ADR-087 Amendment 6, rule 4, writes it; and it names the same
owners again. It signs it with its new key at index 0, holds it, and answers
`awaiting_owners`.

`GET /api/restore/exchanges/{id}/rotation?nonce=<fresh>` answers
`{"answer": <text>, "signature": "0B…"}`, signed as the answer about an
exchange is, the text being `{"event_b64","exchange_id","machine_offer","nonce","role"}`
with role `restore_rotation`, `event_b64` the held rotation's bytes, and
`machine_offer` the JSON of `{"public_key","backup_signing_key","attestation"}`:
the machine's attestation of the rotation's first key beside the key the
restore's offer was attested with; 404 when no rotation is held. The owner's
device, which follows the exchange by itself after approving, reads M's log
from M's witnesses again and signs the rotation only where: it is a rotation
of M made from that log's tip; ADR-087 Amendment 6's rule 6 allows it, with X
revealing the owner key of the generation the log committed to and committing
the pair it makes next, and every other owner carried unchanged; and
`machine_offer` names the rotation's first key, beside the backup signing key
of the restore X approved, with an attestation the device accepts. The first
key is the attested machine's to name.

`POST /api/restore/exchanges/{id}/rotation-signature` with
`{"signature": <indexed signature at X's place>}` gives the machine X's
signature. The machine signs the bytes it holds again, never bytes the caller
sends, and records the rotation with both signatures only where X's verifies
under `owner_key` and opens the digest X committed to (422
`signature_invalid` otherwise, and nothing changes); 404 when no rotation is
held. Then the restore carries on to its receipts as `restoring`. A rotation
X's device has not signed after 24 hours ends the restore
(`owner_did_not_sign`).

Where X does not meet the owners' threshold alone, M makes no rotation. Its
signed answer to `GET .../rotation` carries, in place of `event_b64`,
`ceremony_id`, `from` (the newest establishment event's digest),
`machine_key` (M's new key, made through a salt of the restored machine's own,
which the archive does not carry: ADR-029 Amendment 12 decision 10) and
`machine_offer` (that key's attestation, made beside the key the offer was
attested with). X's device checks the attestation and that `from` is the
newest establishment event M's witnesses hold, then signs, as X, the opening,
in the one form:

    {"ceremony_id", "exchange_id", "expires_at", "from", "identifier",
     "machine_key", "machine_offer", "owner_aid", "role": "open_restore_ceremony"}

where `expires_at` (RFC 3339, UTC) is the restore's own 24-hour bound from
when X's device made the opening. Past it, or where it claims a longer life
than that bound (with five minutes for clocks), the opening counts for nothing:
M opens no ceremony on it and no owner's device signs for it. X's device
sends `POST .../rotation-signature` with
`{"opening": {"text", "signatures", "owner_kel"}}`. M checks every field
against what it holds, that `owner_aid` is X, the signature with X's key log,
and X's witnesses (403 `not_the_approvers_opening` otherwise, and nothing
opens). It then opens the owners' ceremony under `ceremony_id`, inviting every
owner its log names, and answers `{"ceremony"}` with each owner's invitation;
the same opening again answers the same ceremony. X's device answers the
invitations to its front end as `invitations` from
`POST /api/restore/device/outcome`, each to be handed to its owner. The
ceremony runs as every owners' ceremony does; its terms carry the opening as
`restore_opening`, and each owner's device signs only where the opening names
the rotation's machine key, the terms' `machine_offer`, the ceremony and the
organisation, and is signed by an owner M's log names. Once the ceremony's
rotation is recorded the restore carries on as `restoring`; a restore that
ends without it, within the same 24 hours, abandons the ceremony.

Only the exchange carries the restore on. The machine's recovery routes refuse
to finish, cancel or record a rotation for its session (409). An owner may
abandon it there: what it wrote is put back and the exchange is refused
`abandoned`.

A restore refused at any step after the approval writes its code beside the
restore before anything is put back, then puts back whatever its import wrote,
so the machine is as it began: no identity, and its own root seed. Until that
is done the exchange stays `restoring` with its code and the machine proves
nothing as M; a machine that stops part-way through finishes the put-back when
it starts. A refused restore is not spent and leaves the expectation as it was,
so the carrier may begin again; the expectation is held in memory only, so
after a restart whoever set the machine up tells it again. A restart carries a
restore on from where it stopped: past the import it carries on; part-way
through the import it puts back what was written and is refused `interrupted`;
finished and not yet marked live, it goes `live` once the same checks pass,
waiting for witnesses that cannot be asked (`witnesses_unreachable`) for as
long as it runs; it stays `restoring`, refused, only where a fact of the machine
fails (it does not hold M, or M's key, or the rotation from `witnessed_said`).
A restore that finished is never refused once nothing is left to put back. On
`live`, the owner's device asks the new origin to prove M's key in force, read
again from M's witnesses, and only then records the new address, the
measurement, and that the hardware proved itself (not for a development
report).

For `backup_check` the machine stops after step 8. Where its data directory is
on its sealed volume (the question the sealed volume's seed protection asks),
the activity log is unpacked in a scratch place there, read and removed, then
the database is unpacked and migrated there; the place is erased afterwards and
again when the machine starts. Anywhere else nothing is unpacked, the check
stays in memory, the database is checked by its header only, and whether a newer
version changed either is found only by a restore.
Nothing of it is written to unencrypted disk or a log; what is decrypted is
wiped from memory afterwards. The memory is not locked, so swap is not
prevented. It wipes the scratch copy and the
content key, answers `passed`, and is spent: every later expectation and
exchange is `check_machine_spent`.

## Refusal codes

| Code | Given by | Means |
|---|---|---|
| `archive_too_large` | machine | the upload is over its limit |
| `request_too_large` | machine | a body or a key log is over its limit |
| `archive_not_eligible` | device, machine | an added field is missing, or the archive is not complete |
| `archive_needs_more_than_an_owner` | device, machine | split, a passphrase layer, a slot not sealed to an owner, a policy other than `or`, or over 64 slots |
| `header_not_canonical` | device, machine | the header is not in its one form, has a duplicate or unknown member, or is of format version 3 and carries a writer's mark |
| `archive_newer_than_this_software` | device, machine | the header's `format_version` is above the newest this software reads, or, after decrypting, the archive's identity database or activity log has a change this software does not know |
| `exchange_in_progress` | machine | begin while another exchange is held |
| `origin_mismatch` | device | the offer's origin is not the code's |
| `offer_expired` | device, machine | past `expires_at`, or further ahead than 15 minutes |
| `attestation_missing` | device | no report, on a build that requires one |
| `attestation_chain_invalid` | device | the report is not signed by the AMD part it names |
| `attestation_chain_unavailable` | device | AMD's service did not answer; a wait |
| `attestation_binding_mismatch` | device | the report covers another binding or nonce |
| `debug_allowed` | device | the machine was started with debugging allowed; a production device refuses a development attestation with this code |
| `launched_as_production` | device | a development device was shown a machine started without debugging allowed: a machine launched for production |
| `launch_settings_not_accepted` | device | the machine was launched with a launch policy that is not on the build's list of whole values (a migration agent allowed, or any setting not decided on), or its report names a migration agent |
| `measurement_not_accepted` | device | software the device has not accepted, or, on a development device, a report the development root signed at a measurement other than the development one |
| `tcb_below_minimum` | device | the report's firmware is below the minimum the list sets |
| `tcb_policy_missing` | device | a production device's list sets no minimum for this measurement |
| `not_an_owner` | device | this device holds no owner identity that owns M |
| `owner_identity_given_up` | device | the owner identity it holds for M was given up |
| `witnesses_unreachable` | device, machine | M's or X's witnesses did not answer in enough number; a wait |
| `archive_not_in_log` | device, machine | `kel_said` is not M's event at `kel_sn` |
| `identity_signature_invalid` | device, machine | `identity_sigs` is not exactly one signature over the archive text that checks under the key at index 0 of M's key state at `kel_sn`, or, after decrypting, the archive's seed does not derive that key |
| `not_the_machines_key` | device, machine | the one signature is at an index other than 0: by an owner's key, not the machine's |
| `ownership_changed` | device, machine | an establishment event after `kel_sn` names owners |
| `still_running` | device | an address proved M's key in force |
| `cannot_open` | device | no owner seal key of X opens a slot |
| `content_key_mismatch` | device, machine | the opened key does not match the commitment |
| `declined` | device | the person did not approve |
| `exchange_unknown` | machine | no such exchange |
| `already_approved_or_ended` | machine | the exchange is not `offered` |
| `approvals_count` | machine | not exactly one approval |
| `wrong_purpose` | machine | the role is not the machine's purpose |
| `text_mismatch` | machine | the text is not in the one form, or a field the machine supplies differs |
| `not_the_expected_owner` | machine | `owner_aid` is not the expectation's, or the nonce is not one this exchange attested |
| `owner_log_invalid` | machine | X's log does not verify, or the carried log is not the one X's witnesses hold |
| `signature_invalid` | machine | X's signatures do not meet its threshold |
| `not_owned` | machine | the two logs do not show X owns M |
| `log_not_as_approved` | machine | M's witnessed tip is not the approved one, or the rotation's prior event would not be `witnessed_said` |
| `ciphertext_mismatch` | machine | the ciphertext is not the one the header's digest names |
| `sealed_key_mismatch` | machine | the sealed key's digest is not the one signed, or HPKE does not open it |
| `archive_damaged` | machine | a section does not match its digest or cannot be read |
| `not_this_identity` | machine | the archive restores another identity, or a key log other than M's witnessed log |
| `seed_does_not_match_log` | machine | the archive's seed does not derive the keys of M's witnessed tip |
| `keys_moved_since_this_backup` | machine | after the archive was made, M's witnessed log moves M's keys from the ones the archive's seed makes to other keys: a rotation naming the seed's next key beside keys the seed does not make, then an establishment event naming none of the seed's. This machine cannot hold them, and does not check who does |
| `duplicity` | machine | M's witnesses hold two histories |
| `no_room` | machine | not enough space on the sealed volume to check |
| `interrupted` | machine | a restart ended an exchange that was `opening`, or a restore whose import had not finished |
| `internal` | device, machine | a fault of the machine or device; answered with the code only, no words |
| `check_machine_spent` | machine | a check machine that has answered |
| `restore_by_approval_only` | machine | a recovery phrase offered for an eligible archive |
| `abandoned` | machine | an owner abandoned the restore through the machine's recovery routes, and what it wrote was put back |
| `machine_holds_an_identity` | machine | the machine held an identity when the restore was to begin |
| `root_seed_refused` | machine | the machine cannot protect the archive's root seed (no key hardware it can use, or no wrapper), as its root-seed route refuses |
| `stop_not_confirmed` | device | the device could not ask whether M still runs, and the person did not say it stopped |
| `no_witnesses` | device, machine | `restore_identity`: M's key state at the tip names no witnesses, so nothing outside the machine would hold its recovery |
| `more_than_one_key` | device, machine | `restore_identity`: M's owners do not name its keys, M's key state at the tip holds more than one key, and the recovery rotation is the machine's alone |
| `other_owners_must_sign` | device, machine | `restore_identity`: M's owners name its keys and the approver is not one of them, so it neither signs the recovery rotation nor opens a ceremony |
| `not_the_approvers_opening` | device, machine | `restore_identity`: an opening of the owners' ceremony that is not signed by X, names anything but the restore, event, ceremony and key M holds, or is past its `expires_at`; an owner's device gives it, as its refusal to sign the ceremony's rotation, where the rotation's new machine key is not the one the opening names |
| `machine_key_not_proposed` | device | an owner's device asked to sign a rotation naming a new machine key that nobody with standing proposed in the terms: not the machine key in force, not X's opening of a restore, and not an owner's request for a replacement |
| `owner_key_not_committed` | machine | `restore_identity`: where X meets the owners' threshold alone, the approval names no owner key and new pair, or a key that does not open the digest X committed to; where the owners' ceremony makes the rotation, or no owners name M's keys, the approval names an owner key |
| `owner_did_not_sign` | machine | `restore_identity`: the owner's device did not sign the recovery rotation the machine held, within 24 hours |

## Test vectors

Each vector file is produced by the code that the pull request named beside it
adds, from published seeds as `../README.md` describes, and checked
independently by a Python script written from its note.

**The archive's signature** (the pull request that signs archives):
`../../backup/testdata/archive-of-identity-vectors.json`, checked by
`../check_archive_of_identity_vectors.py` (needs `blake3` and `cryptography`).

| Vector | What it pins |
|---|---|
| `content_key_commitment` | a content key to its commitment |
| `canonical_header` | headers to their one-form bytes: a real archive's header; one with every optional member present, every slot member included; one with empty optional members absent; a string holding every character of the escape table and U+007F; empty lists written `[]`; and refusals for a duplicate member, an unknown member, other member order, an empty list written `null` in a header with the added fields, and a character escaped another way (`\u0008` for `\b`, upper-case hex, `&` unescaped) |
| `archive_text` | a header to its ciphertext's digest, the unsigned header's digest, the archive text's bytes and M's signature, for a full archive and a delta |
| `identity_sigs_by_type` | the one signature: by the only key, by the machine's key at index 0 among others after a ceremony, and refused for a key at index 1 and a signature at another key's index (`not_the_machines_key`), two signatures, a key outside the key state and none. Ed25519 only: no key state lists another type yet |
| `identity_sigs_after_rotation` | a signature by the key in force at `kel_sn` that verifies against that key state and not against the keys in force after later rotations |
| `checked_when_made` | an archive that passes the creation check and one failing each part of it: the ciphertext, the content key, the log's event at `kel_sn`, a slot changed after signing, a field missing, a passphrase layer, and 64 and 65 sealed slots |

Pinned by tests rather than vectors: the machine's backup status.

**The exchange** (the pull requests that build it): `../../server/recovery-exchange-vectors.json`,
checked by a script that comes with the exchange (needs `blake3` and
`cryptography`, and implements HPKE from RFC 9180 itself).

| Vector | What it pins |
|---|---|
| `restore_binding` | offer fields and a nonce to the binding, the report data and the six-digit number, for each purpose |
| `minimum_tcb` | reported TCB values at, above and below a minimum in each of the four components |
| `hpke` | a restore key pair and a fixed `ikmE` (RFC 9180 `DeriveKeyPair`) to `aad`, `enc`, the ciphertext and its digest; opening it; refusals on open with a changed `aad`, a changed `enc` and an all-zero `enc`, and to seal to an all-zero public key |
| `approval_text` | fields to the text and X's signatures, for each role, and for a `restore_identity` that names the owner's keys; and which fields the machine supplies. Ed25519 only, as above |
| `decline_text` | fields to the text and signatures |
| `restore_status` | every state's text and signature under the offer's key |
| `header_digest` | an archive's bytes to `header_digest` |
| `machine_refusals` | an honest approval, and one differing in one thing for each machine code a vector can show, each saying whether the exchange stays `offered` |
| `device_refusals` | for each device refusal that needs no network, the inputs and the code |
| `phrase_refused` | an eligible archive with a phrase (`restore_by_approval_only`); a delta, a split and a pre-amendment owner archive that the phrase still opens |
| `two_purposes` | each role refused by a machine told the other (`wrong_purpose`), and a `backup_check` accepted after M's log moved |
