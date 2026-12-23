# ADR-038 — Who claims a machine is not who owns what it founds

**Status:** Accepted
**Date:** 2026-08-30
**Builds on:** ADR-032 (an identity can name who owns it, from its first event),
ADR-034 (an instance is told who may claim it, before anyone can reach it),
ADR-036 (a computer you pair with does not publish who you are)
**Amended:** 2026-11-19 — The owner's proof is also an anchor kept in the owner's own log, made by the identity named as owner (see ADR-087)
**Amended:** 2026-11-30 — A request to prepare a founding is signed over every field the machine records or acts on (see Amendment 2)
**Amended:** 2026-12-07 — The request to prepare carries the founding owner's key and next pair, signed by that key too, and the machine offers no next key; an owner signs one text to have a waiting machine replace a lost one (see Amendment 3)
**Amended:** 2026-12-23 — That text also names the backup keys the request gives, in the one form of the founding texts (see Amendment 4)

## Context

A rented machine founds an identity as its own root and names an owner in that
inception. ADR-034 requires the machine to be told beforehand which identity may
claim it, so that an instance reachable on the public internet cannot be taken by
whoever arrives first. ADR-036 requires that identity to be **pairwise** —
derived for that one machine, meaningless anywhere else.

Both hold. The problem is that one identifier has been doing both jobs.

The claim proves *"I am the party this machine was reserved for."* The seal
records *"this identity is owned by."* Today the same value is used for each, so
the identity the infrastructure provider was told to expect becomes the identity
written into a public inception event, permanently.

## The problem

**The provider necessarily knows the claiming identity.** It was told that
identifier before the machine started — that is the whole of ADR-034, and it is
what stops a stranger taking the machine.

So when that identifier is also sealed as the owner, the provider can read the
published inception of any identity founded this way and recognise its own
customer. It does not need to attack anything. The correlation is published, by
us, in the one event that can never be rewritten.

That is the linkability ADR-036 exists to prevent, reintroduced one step later
and handed to the single party the sealed hardware exists to exclude.

**And the two identifiers have different lifetimes.** The claiming identity is
spent: it is minted so a machine can be reserved in its name, used once, and has
no purpose afterwards. The owner is permanent — it is who the founded identity
answers to for the rest of its existence, and an owner can only be named at
inception. Giving a permanent role to something designed to be ephemeral is how
the ephemeral thing ends up load-bearing.

## Decision

**The identity that claims a machine and the identity that owns what the machine
founds are different pairwise identities, and both are proved in the same
exchange.**

1. **The claim names the identity the machine was told to expect.** Unchanged
   from ADR-034: the machine compares it and refuses anything else.

2. **The founding names a separate owner.** It is supplied in the same request,
   and it is a different pairwise identity derived from the same seed — so it
   costs no extra backup and is recoverable from the recovery phrase alone.

3. **Both are proved, to the same standard.** The claimant demonstrates control
   of the claiming identity, as before. It must equally demonstrate control of
   the identity it is naming as owner — its key, its key event log, and a
   signature over the same challenge. **An owner sealed on an unproved assertion
   could be an identity that never agreed**, and an owner named at inception can
   never be replaced.

4. **Absent a separate owner, the claimant is the owner.** A computer somebody
   pairs from its own screen has one relationship and needs no second identity.
   The separation exists for the case where a third party learns the claimer.

## What this costs

**A second identity to derive, record and prove.** ADR-036 already requires the
derivation index of an owner identity to be stored at mint time, because an index
that is lost can never be re-derived — no rotation, no revocation, no recovery.
That now applies to two identifiers rather than one.

**A larger claim request.** The evidence bundle appears twice. That is the
honest price of two independent assertions; folding them into one is what created
this.

**Nothing changes for a machine you pair with directly.** No provider is told
anything, so there is nobody to correlate against, and the claimant remains the
owner.

## What this does not change

**The machine still founds its own root.** ADR-036 stands: no delegated
inception, nothing naming a parent in what the machine publishes.

**Owners are still named only at inception.** A later event may reorganise a set
of owners that exists; it may not conjure one where there was none. That is why
both identities have to be right the first time and why they are proved before
anything is minted.

## Consequences

An infrastructure provider learns which identity reserved a machine, and learns
nothing about what that machine went on to own. Two machines rented by one person
share no identifier an observer can join, and neither shares one with the identity
either machine founded.

A verifier resolving a founded identity sees an owner it can check signatures
against, and cannot tell from that identifier who rented the hardware or where.

The cost is borne once, at founding, by the party best placed to pay it: the
device holding the seed, which is deriving one identity already and can derive
two.

## Amendment 1 (2026-11-19): what each party signs when a separate owner is named, and who confirms the owner's history

**Status:** Accepted. **Amends:** Decision item 3 of this ADR. **Relates to:** ADR-034 (an
instance is told who may claim it), ADR-016 (the witness protocol).

### What changes

Decision item 3 asked the owner for "a signature over the same challenge" and did not say what the
bytes are. It now does, and the claim signs for the owner it names. The owner's key log is put to
its witnesses as the claimant's is. With that, "to the same standard" in item 3 is true.

### What is signed

Each input is a JSON object of strings with its keys in sorted order and no whitespace, signed as
UTF-8 by the key the signer's own key log puts in force. `challenge` and `machine_public_key` are
what the machine offered, and `claim_token` is the code the claim presents.

String values are escaped as JSON requires, and five characters are written as escapes as well:
`<`, `>` and `&` as `\u003c`, `\u003e` and `\u0026`, and U+2028 and U+2029 as `\u2028` and `\u2029`.
Identifiers, keys and the challenge never hold any of these. A `claim_token` is chosen by whoever
set the machine up and may, so an implementation that signs or checks these inputs escapes them
the same way.

**A claim that names no separate owner signs what it always did.** These bytes do not change:

```
{"challenge":"…","claim_token":"…","machine_public_key":"…","owner_aid":"<claimer>"}
```

**A claim that names a separate owner signs for that owner.** The claimer signs:

```
{"challenge":"…","claim_token":"…","founded_owner_aid":"<owner>","machine_public_key":"…","owner_aid":"<claimer>"}
```

**The owner signs as an owner, for that claimer.** The owner signs:

```
{"challenge":"…","claim_token":"…","claimer_aid":"<claimer>","founded_owner_aid":"<owner>","machine_public_key":"…","role":"founded_owner"}
```

Why it matters: the owner decides the outcome as much as the machine's key does. A claim that did
not sign for its owner could have the owner replaced on the way, or removed so that the claiming
identity is sealed as owner after all. An owner that signed only the exchange would have agreed to
be named by whoever presented its signature. The three inputs have different keys, so a signature
over one is never a signature over another.

### What a machine refuses

A request that names a separate owner is refused, before anything is founded, unless it carries the
owner's key, its key log and its signature. The key must be the one the log puts in force.

### Who confirms the owner's history

A key log shows nothing of an event withheld from it, so a key an identity has rotated away from
still signs correctly against the log as it stood before. The owner's log is therefore put to the
witnesses it designates, by the one check the claimant's is put to: a history a witness contradicts,
or one that cannot be checked, is refused on every machine, and a history nobody confirms is refused
on a machine that was told whom to expect by whoever set it up. A computer paired from its own
screen may have no network, so there an unconfirmed history is accepted and recorded, for the owner
as for the claimant.

## Amendment 2 (2026-11-30): what the claimer signs when it asks a machine to prepare a founding

**Status:** Accepted. **Amends:** Amendment 1, "What is signed". **Relates to:** ADR-030 Amendment 1
(the text form), ADR-087 decisions 6, 8 and 11 and its Amendment 1 (what an exchange is).

### What changes

Amendment 1 signs the challenge, the claim token, the machine's key and the identities named. The
same request carries fields that decide the outcome and that nobody signs: the backup seal keys
(the public keys the machine seals its volume key and its backups to), the owner's encryption keys
and addresses, and the claimer's public key. Anything in the path could change them. The claim is
now made in the request to prepare (ADR-087 decision 6), and that request is signed over all of
them.

### The request

| Request field | In the signed text |
|---|---|
| `exchange_id` | `exchange_id` |
| `adoption_code` | `claim_token` |
| `owner_aid`, `owner_public_key` (the claimer) | the same names |
| `founded_owner.aid`, `founded_owner.public_key` | `founded_owner_aid`, `founded_owner_public_key` |
| `backup_seal_public_keys_b64` | the same name, the keys in the order sent, joined by one comma |
| `owner_did` (the owner's encryption keys) | `owner_did`, as a digest (below) |
| `owner_agent_endpoint`, `owner_oobi` (where the owner is reached, and where its key log can be fetched: its OOBI) | the same names |
| `owner_kel`, `owner_signature`, `founded_owner.kel`, `founded_owner.signature` | not in it |

The text also holds, from the machine's offer and not the request, `challenge`,
`machine_public_key`, `machine_next_public_key`, `machine_next_post_quantum_digest` and
`machine_backup_signing_key`.

The key logs are not in the text: each is signed by its own identity's keys, its key in force must
equal the signed key, and its completeness is put to its witnesses (Amendment 1). A field the
request does not send is the empty string in the text. A field added to the request later is added
to the text in the same change. A request with a field not in this table is refused. Inside the
DID object only the members of its signed form (below) and `kel_sig`, the owner key's signature
over that form, are allowed. A key log's events are checked as key events, not against this
table. A JSON key repeated anywhere in the request is refused.

The request has no field choosing between founding as a root and accepting a delegation. Prepare
founds only a root (ADR-036) and refuses a delegation.

### What is signed

The text is written in ADR-030 Amendment 1's form, which writes `<`, `>` and `&` as themselves,
because an address can hold `&`. Everything else about the form follows ADR-030 Amendment 1, except
that text that is not valid UTF-8 is refused, never replaced. The claimer signs, with the key its
own key log puts in force:

```
{"backup_seal_public_keys_b64":"…","challenge":"…","claim_token":"…","exchange_id":"…","founded_owner_aid":"…","founded_owner_public_key":"…","machine_backup_signing_key":"…","machine_next_post_quantum_digest":"…","machine_next_public_key":"…","machine_public_key":"…","owner_agent_endpoint":"…","owner_aid":"<claimer>","owner_did":"…","owner_oobi":"…","owner_public_key":"…","role":"prepare_founding"}
```

- `challenge` and the four `machine_` fields are what the machine offered when the exchange began.
  `machine_backup_signing_key` is the key it signs its own backups with, and
  `machine_next_post_quantum_digest` is the digest of its post-quantum next key (ADR-087
  Amendment 1).
- Each backup seal key is standard base64 of a 32-byte key, so it holds no comma.
- `owner_did` is the lowercase hex SHA-256 of the bytes the owner's key signs to vouch for its
  encryption keys: `IA-DIDCOMM-KEYS-V1`, then the identifier, the two signing keys, the two
  encryption keys and the cipher suite, each preceded by its length in bytes as four bytes,
  big-endian. Hashing that one existing byte form binds every field in it.

**A separately named founding owner signs the same object** with `role` set to `founded_owner`. It
agrees to the whole founding and to this claimer, who is named as `owner_aid`.

### What the machine checks at prepare, in order

0. The machine may found an identity where it runs, with its root seed protected, and has not
   founded one already.
1. The claim token matches (ADR-034). It is checked first of the request's contents, as today, so
   a caller without it learns nothing about whether the rest of its request was well formed.
2. The claimer is the identity the machine was told to expect, where it was told one.
3. No field outside the table, and no repeated key.
4. There is at least one backup seal key (ADR-030 Amendment 8), and each is well formed.
5. The exchange identifier is the one the machine offered.
6. The claimer's key log and signature, as Amendment 1 checks them.
7. Where a founding owner is named: it is not the claimer, its key log and signature are checked
   the same way, and its log anchors nothing yet (ADR-087 decisions 6 and 8).
8. The identifier inside `owner_did` is the owner identity: the founding owner where one is named,
   and otherwise the claimer.
9. Each history is put to its witnesses, as Amendment 1 says.
10. The machine writes the exchange down (ADR-034 Amendment 1), then answers.

A prepare naming any exchange but the one offered is refused. The same signed text again is
answered with the same prepared event, or as expired after expiry (ADR-087 Amendment 1). A
different signed text for the same exchange is refused.

### What the commit carries

The exchange's identifier and the owner identity's key log: the founding owner's where one is
named (ADR-087 decision 11), and otherwise the claimer's. It needs no further signature. The
machine commits only the bytes it prepared, and the log's anchor is the owner identity's own
signature over exactly those bytes (ADR-087 decision 1). The rest of the commit's rules are in
ADR-087 Amendment 1.

### What stays as it was

A founding no longer accepts any of Amendment 1's three signed texts, including the one it said
would not change. It accepts only the text above. Amendment 1's refusals and its witness check
stand, applied at prepare.

### What existing deployments must do

An owner's device and a machine update together, as ADR-087 already requires. Two test vectors
accompany the implementation: the claimer's text and signature for a founding that names no
separate owner, and the claimer's and the founding owner's for one that does, each with an address
that holds `&`.

## Amendment 3 (2026-12-07): the prepare carries the owner's key, and what an owner signs to replace a machine

**Status:** Accepted. **Amends:** Amendment 2, "The request" and "What is signed".
**Relates to:** ADR-087 Amendment 6 (an organisation's owners alone change its keys and its
owners), ADR-030 Amendment 5 (the owner key is made for the owner identity the founding names).

### What changes

A founding lists the machine's key and the founding owner's key, and commits only to the owner's
next pair (ADR-087 Amendment 6, rules 1 and 2). So the machine offers no next key, and the request
to prepare carries the owner's.

### The request

Amendment 2's table gains four fields:

| Request field | In the signed text |
|---|---|
| `owner_key` | `owner_key`: the founding owner's key, generation 0 of purpose 7 for the owner identity the founding names |
| `owner_next_digest`, `owner_next_post_quantum_digest` | the same names: the digests of that owner's classical and post-quantum next keys |
| `owner_key_signature` | not in it: `owner_key`'s own signature over the text with `role` set to `owner_key` |

The text loses `machine_next_public_key` and `machine_next_post_quantum_digest`, since the offer
has no next key. It is now:

```
{"backup_seal_public_keys_b64":"…","challenge":"…","claim_token":"…","exchange_id":"…","founded_owner_aid":"…","founded_owner_public_key":"…","machine_backup_signing_key":"…","machine_public_key":"…","owner_agent_endpoint":"…","owner_aid":"<claimer>","owner_did":"…","owner_key":"…","owner_next_digest":"…","owner_next_post_quantum_digest":"…","owner_oobi":"…","owner_public_key":"…","role":"prepare_founding"}
```

with `backup_seal_owner_bytes_b64` in it only where the request sends it, as before. Three parties
sign this object: the claimer (`prepare_founding`), a separately named founding owner
(`founded_owner`), and the owner key (`owner_key`), so the key the founding lists is one its holder
agreed to have listed for this founding. The field-by-field contract and its vectors are
`identity-agent-core/contracts/founding/founding-exchange.md`.

### What the machine checks at prepare

After Amendment 2's step 7, the owner key: all four fields are present; the key is an Ed25519 key
written as the engine writes one and is not the machine's own; each next digest is a Blake3-256
digest and the two differ; and the owner key's signature verifies over the text. A request that
fails any of these is refused.

### What an owner signs to have a waiting machine replace a lost one

*Amendment 4 replaces the text below; what each line means is unchanged.*

ADR-087 Amendment 6 lets a machine that waits to be owned take the place of an organisation's lost
machine, through the owners. The owner who asks signs, with its owner identity's key in force, these
eight lines joined by a line feed:

```
identity-agent/replace-a-machine/v2
<exchange_id>
<the offer's challenge>
<the organisation's identifier>
<the key the machine offered>
<ceremony_id>
<from>
<expires_at>
```

So a signature made for one machine, one exchange or one organisation asks nothing of another.
`ceremony_id` is 32 lower-case hex characters the owner's device chooses at random, and the
ceremony the request starts takes it as its identifier. `from` is the digest of the newest
establishment event of the organisation's log as the owner's device reads it with its witnesses.
`expires_at` is an RFC 3339 time no more than a day ahead, the longest a replacement runs, with five
minutes for clocks that differ. So a request starts one ceremony, from one place in the log, for a
bounded time. The waiting machine refuses, with 409 `not_this_replacement`, a request whose `from`
is not the newest establishment event of the log it reads, one that has expired or claims a longer
life, and one naming the ceremony it already holds. Each owner's device checks the same text with
the ceremony it was invited into and the event the rotation follows, and refuses an expired request.
The request (`POST /api/pairing/replace`) carries `exchange_id`, `adoption_code`, `owner_aid`,
`owner_public_key`, `owner_kel`, `owner_signature`, `ceremony_id`, `from`, `expires_at`,
`organisation`, `log` (the organisation's log as the owner holds it) and the backup seal keys and
owner bytes, and nothing else. The claim token, the
claimer the machine was told to expect and the exchange are checked as at prepare; the claimer must
be an owner the organisation's log names.

## Amendment 4 (2026-12-23): what an owner signs to replace a machine names the backup keys

**Status:** Accepted. **Amends:** Amendment 3, "What an owner signs to have a waiting machine replace
a lost one". **Relates to:** ADR-029 (what an owned Identity Agent seals its backups to), ADR-030
Amendment 8 (nobody becomes an owner without giving a backup key).

A request to replace a machine gives the asking owner's backup keys and their owner bytes, and the
new machine seals its backups to them. The owner signs them with the rest, as a founding owner does.

### The text

One JSON object in the one form Amendment 2 gives every founding text:

```
{"backup_seal_owner_bytes_b64":"…","backup_seal_public_keys_b64":"…","ceremony_id":"…","challenge":"…","exchange_id":"…","expires_at":"…","from":"…","machine_public_key":"…","organisation":"…","role":"replace_machine"}
```

The two backup fields join the request's values in the order sent, with one comma, as in a founding.
Both are always in the text, because a request without them is refused. The other fields are those of
Amendment 3. The contract and its worked example are
`identity-agent-core/contracts/founding/founding-exchange.md`.

What the request carries beside these needs no place in the text. The claimer's identifier and key
are proven by its key log, the organisation's log by its own signatures and its witnesses, and the
adoption code is compared with the machine's own.

### Who checks it

- **The waiting machine,** before it starts the owners' ceremony. A request that does not prove who
  makes it is answered `403` with `code` `request_not_proven`, and nothing is made.
- **Every owner's device,** before it signs the rotation. The ceremony's terms give the backup keys
  with the rest of the request (`replacement.backup_seal_public_keys_b64` and
  `replacement.backup_seal_owner_bytes_b64`). Terms that differ from what the asking owner signed are
  refused with `machine_key_not_proposed`. Whoever holds an invitation to the ceremony can read
  them: they are a public key and bytes that every archive's header shows, and open nothing.

### Versions

The earlier text, `identity-agent/replace-a-machine/v2`, is never accepted for this one.

| From before this amendment | What happens |
|---|---|
| The device of the owner who asks | The machine answers `400` with `update_needed`. Nothing is made, and the offer and code stand. |
| The waiting machine | It refuses the request before it makes anything. The owner's device answers `409` with `update_needed`, and says that the machine is the one to update. |
| The device of another owner | It refuses to sign, with `machine_key_not_proposed`, because it knows only the earlier text. Its person updates it and signs the same rotation; the replacement waits up to its one day. |
| The waiting machine, asked by an earlier device, with another owner's device of this version | That device refuses to sign, with `Refusal-Code` `update_needed`. |
| A replacement already under way when its machine is updated | It is over, and the owner asks again. An owner whose device had signed its rotation confirms there that it is abandoned, which the device takes once a day has passed since it signed. Where that owner is needed for the threshold, the new replacement waits for that. |
| A replacement whose rotation was made, and whose machine stopped before it recorded any backup key and was then updated | The machine finishes it with the keys the owners gave when they accepted. It takes none from the request, and logs which owner has none until they give one at an ownership ceremony. |

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| Another owner's device from before this amendment does not say that it is the one to update. | Goes away on upgrade | No: it signs nothing until it is updated. | Update that device. | none needed |
| The machine cannot tell whether the owner can open what is sealed to the key. | Not built yet | No: the key is the one the owner's device gave. | The owner's device compares the key recorded for it with the one it makes (ADR-030 Amendment 8). | tracked |
