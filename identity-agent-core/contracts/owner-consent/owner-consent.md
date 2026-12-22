# An owner's consent from the device that holds their key

What an owner signs, on their own device, to consent to one request that
somebody acting for them asked their Identity Agent for and could not make
themselves (ADR-094). The Identity Agent kept the request exactly as asked and
showed it to the owner in a signed Ask (action 10, `owner_consent`); the owner's
signature over the string below is what lets the Identity Agent run it, once.

## The string signed

Seven lines, joined by a single line feed (`\n`, no line feed after the last),
in UTF-8:

| Line | Holds |
|---|---|
| 1 | `IA-CONSENT-V1` |
| 2 | the identifier of the Identity Agent the consent is for, which runs the request |
| 3 | the request's method, upper-cased |
| 4 | the request's path, exactly as it will be run, beginning `/api/` |
| 5 | the time the owner's device signed, RFC 3339 |
| 6 | the Blake3-256 digest of the request's body, as CESR qb64 (`E` and 43 characters); an empty body has the digest of no bytes |
| 7 | the Blake3-256 digest of the exact bytes of the Ask the owner was shown, as CESR qb64 |

Lines 2 to 6 are those of an owner's request (`IA-REQ-V2`). The first line
differs, and the seventh is added, so a consent is never an owner's request: an
Identity Agent's check of an owner's request rebuilds `IA-REQ-V2` and never
accepts this string, and the check of a consent never accepts that one.

The signature is Ed25519 (RFC 8032) over the string's bytes, by the owner's key
in force, as CESR qb64 (`0B` and 86 characters). An owner whose key log puts a
post-quantum key in force also signs the same bytes with it.

## What a verifier checks

Given the string, the signature, the owner's key, the request's body, and the
identifier of the Identity Agent that ran it (the issuer of a credential the
request led to):

1. The string has exactly seven lines and the first is `IA-CONSENT-V1`.
2. Line 2 is the Identity Agent that ran it. Otherwise `other_identity_agent`.
3. The signature verifies under the owner's key. Otherwise `bad_signature`.
4. Line 6 is the digest of the body given.

Line 7 cannot be checked from a credential: the Ask is not in it. That the
owner was shown that Ask is the Identity Agent's record. The Identity Agent
itself checks line 7 against the Ask it keeps, before it runs anything.

## Worked examples

`owner-consent-vectors.json`, from a published seed: each vector gives the
inputs, the string, the signature, and whether a verifier accepts it or the
reason it refuses. Checked independently by `../check_owner_consent_vectors.py`,
which needs the `blake3` module.
