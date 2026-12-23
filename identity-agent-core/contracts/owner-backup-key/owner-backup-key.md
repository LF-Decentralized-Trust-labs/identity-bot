# The key an owner gives to open an organisation's backups

An Identity Agent with owners seals its backups to a public key of each owner's
(ADR-029). An owner gives theirs when they accept an ownership ceremony. This is
the other way, with no ceremony (ADR-029 Amendment 17): the Identity Agent shows
a code, the owner's device scans it and posts a signed **statement**, and the
Identity Agent answers a signed **receipt**.

Only a public key is ever sent. What opens the backups stays on the owner's
device.

## The form of both texts

Each is the one form this protocol signs: a JSON object whose every value is a
string, the names in ascending order, with no whitespace. No value here holds a
character JSON escapes. The signature is over those bytes, by Ed25519
(RFC 8032), as CESR qb64 (`0B` and 86 characters). A text that is not in this
form, or has a field missing, empty or added, is refused.

## The Ask

Action 11, `give_backup_key` (`docs/action-code-registry.md`). The Identity
Agent signs it with its key in force and it ends ten minutes after it is made.

## What the owner's device checks before it signs

- The Ask is unexpired, was served from the host of `agent_oobi`, and is signed
  by the key of the Identity Agent it names (`signer_oobi` is `agent_oobi`).
- That Identity Agent's key log, read from its witnesses from the inception on,
  verifies, and the log it serves ends at the same establishment event.
- The Ask is signed with the first key of that event.
- The event names, as an owner, an owner identity this device minted, has not
  given up, and knows no duplicity of.
- That owner agreed to own it: the owner identity's own log anchors it, or, for
  an owner brought in, a rotation in its log that names them lists for them a
  key this device made for that owner identity, and carries a signature by that
  key. The device compares the key with those it makes itself. That the log
  lists a key and carries its signature proves nothing alone: whoever writes a
  log chooses the keys in it, and an owner's identifier and key are public.

Otherwise it sends nothing.

## The statement

| Field | Holds |
|---|---|
| `role` | `an_owner_gives_the_key_that_opens_the_backups` |
| `organisation` | the identifier of the Identity Agent the key is for |
| `prior_said` | the digest of that Identity Agent's newest establishment event |
| `prior_sn` | its sequence number, lower-case hexadecimal, no leading zero |
| `owner_aid` | the owner identity giving the key, as that key log names it |
| `backup_seal_public_key_b64` | the X25519 public key, 32 bytes, standard base64 |
| `backup_seal_owner_bytes_b64` | the bytes of the owner identity that key belongs to, 32 bytes, standard base64 |
| `ask` | the Blake3-256 digest of the exact bytes of the Ask answered, signature included, as CESR qb64 |

It is signed with the owner's key: the key that establishment event lists at
the place of `owner_aid` among the owners it names. The first key listed is the
Identity Agent's own, and the owners' follow in the order the event names them.

It is posted as `{"statement": "<the text>", "signature": "<qb64>"}` to
`POST /api/owner-backup-keys`.

## What the Identity Agent checks

In this order, against its own key log and nothing else. A refusal changes
nothing and leaves the Ask as it was. It is answered as
`{"error": "<why, for a person>", "code": "<below>"}` with the HTTP status
given; read the `code`, not the status or the words.

| Check | `code` | Status |
|---|---|---|
| The text is in the form above, with exactly these fields, and the key is one a backup can be sealed to: 32 bytes in the one way standard base64 writes them, and none of the X25519 values that give an all-zero secret with every key | `not_a_backup_key_statement` | 400 |
| `ask` is an Ask this Identity Agent made since it started, not ended, and among the newest 32 it made | `ask_not_open` | 410 |
| `organisation` is this Identity Agent | `other_organisation` | 409 |
| `prior_said` and `prior_sn` are its newest establishment event | `key_log_differs` | 409 |
| `owner_aid` is an owner that event names | `not_an_owner` | 403 |
| The signature is by the key listed at that owner's place | `bad_signature` | 403 |
| The Ask has taken no statement yet | `ask_already_answered` | 409 |
| The key and its owner bytes are no other owner's, and there is room for it | `key_refused` | 409 |

`not_recorded` (503) can come at any point after the Ask is found open: the
Identity Agent could not read or write its own records, or could not sign the
receipt. It says nothing about the statement. The device cannot tell from it
whether the key is recorded, so it says so and has a new code scanned.

An answer of 401, 403, 404 or 405 with none of these codes is from an Identity
Agent that has no such route yet, and cannot take a key until it is updated.
Any other answer that is not the receipt leaves it unsaid whether the key is
recorded.

The key replaces every key recorded for that owner, and no other owner's.

**The same statement again.** An Ask takes one statement. The same statement,
byte for byte, sent again while the Ask is open is answered with the same
receipt, for as long as the key it gives is still recorded for that owner, and
records nothing. Otherwise it is `ask_already_answered`.

## The receipt

| Field | Holds |
|---|---|
| `role` | `the_key_an_owner_gave_is_recorded` |
| `organisation` | the Identity Agent that recorded it |
| `statement` | the Blake3-256 digest of the statement's text, as CESR qb64 |

Signed with the Identity Agent's own key in force, and answered as
`{"receipt": "<the text>", "signature": "<qb64>"}`.

The owner's device builds the text it expects from the statement it sent,
compares it byte for byte, and checks the signature with the first key of the
newest establishment event it read from the organisation's witnesses. Only then
does it say the key is recorded. A receipt carries no time: the statement names
an Ask, and an Ask carries a nonce that is new each time.

## Worked examples

`owner-backup-key-vectors.json`, from published seeds: statements with their
signatures, each accepted or refused with the first reason above that needs
only what the file states, and receipts, each believed or not. Checked
independently by `../check_owner_backup_key_vectors.py`, which needs the
`blake3` module.
