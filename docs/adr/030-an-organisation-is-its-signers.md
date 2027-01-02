# ADR-030: An Organisation Is Its Signers

**Status:** Superseded in part by ADR-032 (2026-07-31)
**Date:** 2026-07-29
**Amended:** 2026-11-29 — an invite is redeemed only by whoever proves control of the identity it names (see Amendment 1)
**Amended:** 2026-12-03 — an owner holds a key of its own (see Amendment 2)
**Amended:** 2026-12-06 — an invite to found an organisation that has no identity yet is redeemed as the identity its black box is issued to (see Amendment 3)
**Amended:** 2026-12-07 — an owner key is made for the owner identity the organisation's log names, at the claim for a founding and at the redeem for a ceremony, and an owner agrees and signs as that owner identity (see Amendment 5)
**Amended:** 2026-12-15 — ownership and employment are separate: an owner change issues and revokes no employee credential (see Amendment 6)
**Amended:** 2026-12-21 — an invite is signed by the organisation it names, and an agreement to own names its invite (see Amendment 7)
**Amended:** 2026-12-23 — nobody becomes an owner without giving a backup key (see Amendment 8)

> **Read ADR-032 first.** This ADR is right that an organisation must answer to
> people, and its account of why an unowned organisation is a defect still
> stands. What it gets wrong is the mechanism. It says an organisation's
> identity IS its owners' key set and cannot exist until they sign; an
> organisation built that way cannot act without them, so it can neither hold a
> relationship nor keep its own address current on its own.
>
> ADR-032 replaces that: the organisation has its own key, and names its owner
> in the same event that creates it. Everything below about seal-before-roster
> ordering, refusing an owner with no key material, and next-key digests on
> multi-signature inception remains correct and implemented.

## Context

An organisation's agent created its own identity, and whoever redeemed a one-time invitation was written into a table as `Super Admin` with a signature filed beside it as evidence.

Nothing consulted that evidence before acting. The owner-authority lookup falls back to *"this agent's own identity is the authority"* when no record is sealed, so the organisation owned itself. Where the agent runs on hardware its owner does not control, that means the host holds the only key that matters and nobody outside it can prove otherwise.

The fallback is why this was invisible rather than broken. Everything kept working — it was simply signed by the wrong party.

Separately, multi-signature inception passed `ndigs=[]`, committing to no successor keys. An identity created that way **can never be rotated**: a signer whose key is compromised could never be replaced, and transferring ownership is itself a rotation.

## Decision

> **Superseded — see ADR-032 and its 2026-07-31 amendment.** The organisation's
> ROOT is multi-signature over its owners, and that root delegates a single-key
> operating identity which does the day-to-day work. The claim below, that the
> organisation as a whole cannot act without the threshold, is what changed.

**An organisation's identity is a multi-signature identity whose keys are its owners.** Not a record listing who owns it — the keys themselves.

That makes the properties structural rather than enforced by a handler:

- It cannot exist until the signers sign, because the inception event *is* the signing. Before threshold there is no AID, not a pending flag.
- It cannot act without the threshold, because that is what a multi-signature identity is.

The founding ceremony seals the signer as the agent's owner authority, **before** the roster is written. Ordering is the design: roster-first would mean a failed seal leaves an organisation that looks founded — an active administrator on the list — while still answering to nobody. Sealing first means a failure leaves it unfounded, which can be done again.

A signer with no public key is refused rather than recorded, since an organisation whose owner cannot be verified is the condition the ceremony exists to prevent.

Multi-signature inception now carries next-key digests, so the identity can rotate.

Two consequences worth stating explicitly, because they are not obvious:

**Signers sign once, not continually.** They bring an operating identity into being; that identity hires, scopes and revokes. Signers are needed again only for things that change the organisation itself — adding or removing a signer, changing the threshold, rotating the root, revoking the operating identity. Otherwise five owners would have to sign to onboard a receptionist.

**Employees are credentials, not delegations.** A delegation is anchored in the delegator's log, so employees-as-delegates would make every hire a threshold-signed event, published in the organisation's public log, growing with headcount forever. Credentials issue from the operating identity's registry instead.

## Consequences

**Good.** The organisation stops owning itself. A two-owner organisation cannot act without both, and cannot be founded by one. Ownership becomes checkable by anyone rather than asserted by a table.

**Costly.** Founding now requires collecting signatures from every designated signer, which is a multi-party ceremony rather than one HTTP call. An organisation whose signers cannot assemble cannot be founded — correctly, but it is a real constraint.

**Accepted risk.** An `n`-of-`n` threshold means losing any one key ends the organisation's ability to act. This is why the recovery phrase is treated as one key in the signer set rather than a separate mechanism: with two or more owners it works only alongside one of them, so a found printout is not the organisation, and its presence turns 2-of-2 into 2-of-3.

## Alternatives Considered

**Keep the roster and check it before acting.** Rejected: it makes ownership a thing the software chooses to honour rather than a thing the identity *is*. The fallback that caused this bug would still exist, one layer up.

**Delegation for organisations that own organisations.** Rejected. A delegation cannot be transferred, only destroyed — so a delegated organisation could not change hands without killing its identity and everything it ever signed. Separate inception with the parent as a signer makes a transfer of control a key rotation: the AID is unchanged and everything it signed still verifies. An identity that can outlive a relationship must not have that relationship built into it.

**Weighted thresholds at founding.** Deferred, not rejected. Founding is unanimous regardless; the ongoing threshold is configurable, and weighted forms are a later refinement.

## Amendment 1 (2026-11-29): an invite is redeemed only on proof of control

**Status:** Accepted. **Amends:** the Decision's sealing of the signer as owner authority.
**Relates to:** ADR-034 (an instance is told who may claim it, and a code is never what
authorises a claim), ADR-038 Amendment 1 (what a claim signs, and who confirms the history).

The redeem and the sealing this amends are not the part of this ADR that ADR-032 superseded.
ADR-032 replaced the claim that an organisation's identity is its owners' key set; the sealing
of the owner authority at founding still stands, and is what this amendment changes.

### What changes

The Decision seals whoever redeems a founding invite as the owner authority, and refuses a
signer with no public key. It did not ask the redeemer to show that the key belongs to the
identifier they name. The invite's token travels in a link or a code, and an identifier an
inception names as owner is public, since an inception is part of its identifier's content. So
anybody who saw the link could redeem first under the anchored identifier with a key of their
own, and that key was sealed. A verified log of the real owner never reaches that key, so the
seal kept answering for the owner.

A founding invite, and an ownership ceremony's invite, are now redeemed only on proof of
control, the proof a claim gives a machine (ADR-034, ADR-038). The redeem carries:

- `owner_kel`, the key log of the identifier in `pairwise_aid`, each event as its canonical
  bytes (`raw_bytes_b64`) and the controller's signature (`cesr_signature`); and
- `owner_signature`, a signature by the key that log puts in force over the redeem's
  canonical text.

The key in `public_key` must be the key the log puts in force. All of this is checked before
anything is recorded or sealed, on both paths, so a ceremony acceptance records only a key
proven to be the named identifier's.

Proving the owner by the owner's own key log is the principle ADR-087 applies to ownership
itself, where an owner is proved from its own log as well as the founded identity's, never from
one record alone.

### What is signed

One JSON object of strings with its keys in sorted order and no whitespace, signed as UTF-8:

```
{"after_next_post_quantum_digest":"…","after_next_public_key":"…","backup_seal_public_key_b64":"…","invite_token":"…","machine_owner_aid":"…","name":"…","next_post_quantum_digest":"…","next_public_key":"…","oobi":"…","pairwise_aid":"…","public_key":"…","role":"redeem_signer_invite","vouch_payload":"…","vouch_sig":"…"}
```

Every field the redeem records is in it, and a field the redeem does not send is signed as the
empty string. `invite_token` is the invite's token, so a signature made for one invite redeems no
other. The token is random, minted by the inviter and spent by the redeem, so it does the work of
a challenge and no round trip is needed. `role` keeps a redeem's signature from being taken for
any other exchange's.

Unlike a claim's input (ADR-038 Amendment 1), `<`, `>` and `&` are written as themselves. Names
and addresses hold them. U+2028 and U+2029 are written as the six-character escapes `\u2028`
and `\u2029`. The quotation mark and the backslash are written as `\"` and `\\`.
Control characters below U+0020 are written as `\b`, `\f`, `\n`, `\r` or `\t` where
those exist, and as `\u00XX` in lower-case hex otherwise. Bytes that are not valid UTF-8
are written as `\ufffd` (U+FFFD), so a signer must send valid UTF-8 or the text it signed
will not match. Every other character is written as itself, in UTF-8.

### What is refused

A redeem with no key log or no signature, a key log that does not prove its own authorship, a
signature not made by the key that log puts in force, or a `public_key` that is not that key is
refused with `403 Forbidden`, and the invite is handed back. An implementation that mounts its
own redeem route can tell this refusal from any other failure, and answers `403` too. A key
log longer than a sign-in carries is refused, and so is a body larger than an honest redeem can
be.

### Who confirms the history, and what is conceded

The key log is put to the witnesses it designates. A history a witness contradicts, or one that
cannot be checked, is refused. A history nobody confirmed is accepted.

That last point is a concession, stated with its bound. The identifier an owner's device mints
for one relationship names no witnesses, so refusing an unconfirmed history would refuse every
owner. For such an identifier, a key it has rotated away from still signs correctly against its
log cut short before the rotation. A claim to a machine makes the same concession, bounded by
the claim's window and a code shown on the machine's own screen. Here nothing shortens it: it
lasts as long as the invite is outstanding, and is kept out only by the secrecy of the invite's
link and by the retired key itself. An identifier that names witnesses does not have it.

### What the proof establishes

It establishes that whoever redeemed holds the identifier they named. Where the inception
already names its owner, that settles who may found. Where the inception names nobody, the
invite goes to whoever first proves an identity of their own, as it did before. An invite to a
person not yet known can say nothing more about who they are.

## Amendment 2 (2026-12-03): an owner holds a key of its own

**Status:** Accepted. **Amends:** Amendment 1's "What is signed" and the keys a ceremony records.
**Relates to:** ADR-089 (every key is made by the key derivation contract).

An owner's identifier with an organisation (purpose 2 of the key derivation contract) is what
the organisation shows, signs in and answers to. The key the organisation puts in its own list
of keys is a different key: the owner key, purpose 7, made from that identifier. So the key in
an organisation's key state is never the key that signs the owner's sign-ins, vouch and
statements.

### What is sent and signed

`public_key` stays the identifier's key in force. The redeem gives the owner keys beside it:
`owner_key`, `owner_next_key`, `owner_next_post_quantum_digest`, and, for the second rotation of
a hand-over, `owner_after_next_key` and `owner_after_next_post_quantum_digest`. They take the
place of `next_public_key`, `next_post_quantum_digest`, `after_next_public_key` and
`after_next_post_quantum_digest`, which are no longer sent. The signed text is the same form,
with these fifteen keys:

```
{"backup_seal_public_key_b64":"…","invite_token":"…","machine_owner_aid":"…","name":"…","oobi":"…","owner_after_next_key":"…","owner_after_next_post_quantum_digest":"…","owner_key":"…","owner_next_key":"…","owner_next_post_quantum_digest":"…","pairwise_aid":"…","public_key":"…","role":"redeem_signer_invite","vouch_payload":"…","vouch_sig":"…"}
```

Two signatures are made over it: `owner_signature` by the identifier's key in force, as before,
and `owner_key_signature` by the owner key. The first says the owner keys are the identifier's;
the second says the owner key agrees that it belongs with this identifier at this invite. Each
side is proved. A redeem with no owner key, an owner key that is the identifier's own key, or an
owner key signature that does not verify is refused with `403 Forbidden`, as Amendment 1's
refusals are.

### What a ceremony records

A ceremony puts the owner keys, not the identifier's key, in the organisation's rotation, and
the seal that names the owner still names the identifier. The founding path, which seals the
identifier and its own key as the owner authority, does not change.

### Which owner key comes next

It is read from the organisation's own key log, never from a counter on the owner's device: the
generation the newest establishment event commits to for this owner, or for an owner the log has
never named, the first. There is no limit on how many ownership changes an owner can sign. The
owner's device signs a ceremony's rotation with its owner key only where that rotation names the
owner's identifier, or follows one it signed that did. The `generation` a front end gives when it
asks the device to sign (`POST /api/redeemed-invites/ceremony-signature`) is the stage of this
ceremony's keys: 0 for the owner key the organisation's log showed was next at the redeem, which
signs the first rotation, and 1 for the one it commits to, which a hand-over's second rotation
reveals. It is not an absolute generation.

## Amendment 3 (2026-12-06): a founding owner agrees before the organisation exists

**Status:** Accepted. **Amends:** Amendment 1's founding path and Amendment 2's "What is sent
and signed" for an invite to found an organisation.
**Relates to:** ADR-036 (a computer you pair with does not publish who you are), ADR-038 (who
claims a machine is not who owns what it founds), ADR-087 (an owner's key log anchors the
Identity Agent it founds), ADR-089 (every key is made by the key derivation contract).

### What changes

An organisation founded by the exchange of ADR-087 has no identity until its machine is claimed,
and its owner has to agree before that: the machine is told before it starts which identity may
claim it (ADR-034). So the core that invites the owner mints the invite with no identity: the
invitation names the organisation it will be and nothing else.

The person's Identity Agent used to treat every invite as one to an organisation that exists. It
verified the organisation's key log, made the person's identifier with the organisation from it,
and made owner keys from that identifier. With no identity to verify, it refused, and nobody
could become the founding owner of an organisation founded this way.

### Which invite is an invitation to found

The person's Identity Agent takes the founding path only where the invitation names no
organisation at all: no `org_aid`, `site_aid`, `org_oobi` or `site_oobi`. An invitation that
names any of them is verified as before, and one that cannot be verified is refused. It never
falls back to the founding path. An invitation to found that gives no organisation name is
refused before anything is shown, and the screen says that the name and picture are the
inviter's word.

The inviting core decides by the invite's own record, never by the request. An invite it minted
while it had no identity is an invitation to found. Once it has an identity such an invite is
refused: it was an invitation to found, and that is over. Every other invite is redeemed exactly
as Amendments 1 and 2 say. The invite is read, spent and handed back in the one function that
accepts a redeem, so an implementation that mounts its own redeem route calls that function and
writes its roster only after it returns.

### Who agrees: the identity the black box is issued to

There is no organisation to make an identifier with: it has no identifier and no key log, and
its name is the inviter's word. What does exist is the relationship the person is starting with
whoever provides the black box the organisation will run on. So the person agrees as the
identity the black box is issued to: an owner identity (purpose 8 of the key derivation
contract) that the person's Identity Agent makes for this one invite, from its own root seed,
founded with a witness that receipts it. It is never used for another invite, and a retry of the
same invite, from the same device while it runs, is made as the same identity (see Limits). It is kept: whoever provides the machine knows its
customer by it.

It is sent as both `pairwise_aid` and `machine_owner_aid`, which must be equal. The redeem is
the form Amendment 2 gives, with `public_key` that identity's key in force, `owner_kel` its key
log and `owner_signature` its signature, and with the owner key fields and `owner_key_signature`
empty. A founding redeem that gives an owner key, or names two identities, is refused with
`400 Bad Request` before anything is spent.

The owner identity named in the founding is a different identity. It is made when the machine
is claimed, the identity the black box is issued to signs for it and it signs back (ADR-038),
and its own key log anchors the founding (ADR-087 decision 11). There are two because there are
two relationships: the provider of the machine must not be able to find its customer in the
organisation's public founding event.

**No owner key is made at a founding redeem.** An owner key (purpose 7) is made from the
identifier the organisation's key log names its owner by, and that does not exist yet.

### What the person signs

Besides the redeem, a founding vouch, in `vouch_payload` and `vouch_sig`:

```
{"action":"found_org","invite":"…","name":"…","org_name":"…","signer_aid":"…","v":"VOUCH1"}
```

`invite` is the lower-case hex SHA-256 of the invite's token, so the vouch can be kept without
the code that redeems it. `org_name` is the name the invitation showed, `signer_aid` the
identity the black box is issued to, and `name` the name the redeem gives. It is signed by the
key the redeem proves. The inviting core refuses a vouch that does not verify, or that names
another invite, another identity, another name for the person, or a name other than the one it
invites under. A founding vouch names no organisation identifier, so it never shows a name on an
owner list.

### What the identity the black box is issued to signs

Only its own founding event, the redeem text, the founding vouch, the signed request asking the
inviting core what it published for the invite, the claim and the cancellation a machine was told
to expect from it, and owner requests. None of these can be read as a key event.

### A lost answer

Once a founding owner is sealed, every founding redeem is decided by the sealed owner first,
before the invite's own state is looked at:

- one that names the identity and the key already sealed, proves them, and carries a vouch made
  at the invite it names is answered as the first redeem was. Nothing is recorded again; the
  founder's roster entry is written then only if the first redeem could not write it, and the
  invite stays spent whatever happens next. At an invite that is unknown or has expired it is
  refused with 400;
- one that names the sealed identity and key but fails the proof or the vouch is refused with
  403 and the reason, so a founder whose retry fails is told why;
- any other is refused with 409, because the inviting core answers to an owner already. The same
  409 answers any other redeem that would seal a second owner, which was a 500.

Before an owner is sealed, a refusal for the invite itself (unknown, used, expired, or minted
before the organisation was founded) is 400, and a redeem that does not prove control is 403, as
before.

### Who confirms the history

The identity the black box is issued to is founded with a witness that receipts it, so a
founding redeem made as an identity that names no witness is refused with 403, and Amendment 1's
concession for an identity that names none does not apply to a founding. The inviting core asks
the witnesses it names. A history they contradict, or one that cannot be checked, is refused; a
history none of them confirmed, because none answered, is accepted and logged, as Amendment 1
says for any redeem.

### Limits

- **Whoever redeems a founding invite first is accepted** (as Amendment 1 says). Known fix, not
  built: the founding code carries a one-time key and a secret of the inviting core's, the redeem
  is sealed to them, nobody becomes the owner until the person confirms at the inviting computer,
  and two phones using one code means nobody does.
- **A founding invite does not expire.** Known fix, not built: an expiry of minutes, and one
  founding invite live at a time.
- **The founder's name is not shown on the owner list.** Known fix, not built: once the
  organisation exists, the owner identity named in the founding signs an ordinary vouch that names
  the organisation's identifier.
- **An organisation that the inviting core founds itself, rather than by the exchange, is named
  and not anchored**, so the owner's device signs no owner request for it. Known fix: an
  organisation is founded only by the exchange. *Closed by Amendment 5.*
- **An invite minted after the organisation has an identity is redeemed as before**, as the
  person's identifier with the organisation. Accepted until the limit above was closed. *Closed
  by Amendment 5.*
- **The relationship with whoever provides the black box stays with the founder's identity** and
  cannot be handed on, so if the organisation's owners change, the first founder still holds it.
  Known fix, not built: the relationship moves to an identity that belongs to the organisation
  and follows its owners.
- **A device that agreed to a founding invite before this amendment holds a relationship kept
  under an empty name.** Nothing is looked up under an empty name, so it is never used again. It
  is not migrated. Accepted by design.
- **A failed redeem leaves an unused identity on the person's device**, as before. Accepted by
  design: it is never handed out again.
- **A device that restarts while its founding redeem is in flight forgets which identity it agreed
  as.** It keeps that per invite in memory only, so if the inviting core sealed the redeem and the
  answer never arrived, a new scan mints another identity and is refused, and the organisation is
  set up again on that computer, as for a lost device below. The same happens if the same invite
  is reached again through a different address of the inviting core, because the device keeps the
  identity by the address and the invite. Known fix, not built: the device
  keeps the identity it agreed as for each founding invite in its own store before it sends the
  redeem.
- **The witness check at a founding catches an identity made wrongly, not a dishonest device.**
  An identity that names any witness passes it, even one that never answers. Accepted by design:
  what decides who founds is the proven key, and an unanswered history is logged.
- **A founder whose device is lost before the machine is claimed** means setting the organisation
  up again on that computer, because nothing removes a sealed owner. Accepted by design: sealing
  once is what keeps the public redeem route from replacing an owner.

## Amendment 5 (2026-12-07): an owner agrees as the owner identity the organisation's log names

**Status:** Accepted. **Amends:** Amendment 2's "What is sent and signed" and "Which owner key
comes next", and closes two of Amendment 3's limits.
**Relates to:** ADR-061 Amendment 6 (the ceremony is one rotation), ADR-087 Amendment 6 (an
organisation's owners alone change its keys and its owners), ADR-089 (every key is made by the key
derivation contract).

### What changes

An organisation's key log names its owners by owner identities, and lists one owner key for each
(ADR-087 Amendment 6, rule 7). So an owner key (purpose 7 of the key derivation contract) is made
only for an owner identity the organisation's log names, or will name, and an owner signs as that
owner identity, never as the person's identifier with the organisation.

### At a founding

The owner key is made on the owner's device when the machine is claimed, for the owner identity the
founding names: the one its owner seal names, made at the claim (ADR-038), never the identity the
black box is issued to. The device makes that identity's owner key of generation 0 and its next
pair, and sends them in the request to prepare (ADR-038 Amendment 3), where the founding lists the
key beside the machine's. A founding redeem (Amendment 3) still carries no owner key.

### At a ceremony invite

The person's Identity Agent redeems an invite to an organisation that exists as the owner identity
the organisation's verified log names, where it holds one, and otherwise makes a new owner identity
(purpose 8) to be brought in. The redeem's answer gives it as `owner_aid`; `pairwise_aid` and
`machine_owner_aid` carry the same identifier for readers written before this amendment. The device
keeps, for the invite, who redeemed it and as which identity, and the place it signs at for each
event.

Added 2026-12-22: the owner identity it answers as is one that agreed to own that organisation
(`theOwnerIdentityThatAgreed`). Either is enough:

- the owner identity's own key log anchors the organisation, as it does from a founding. A device
  restored from a copy made before the anchor reads it from that log's witnesses;
- the organisation's log carries, on a rotation that names the owner identity, a signature by the
  owner key it lists for it, and that key is one the device makes for that owner identity, as it
  does once an owner has been brought in or has signed any later change.

Where the log names an owner identity of the device and none of them agreed, the device refuses the
invite, and makes and sends nothing. The same rule holds where the owner asks a waiting machine to
take the place of the organisation's (ADR-087 Amendment 6, rule 12), and where the device signs a
rotation under an invite it accepted, if the log names that owner identity now.

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| An owner whose device was restored from a copy made before their founding was finished is refused while the witnesses of their own key log cannot be read, and for good where that log names none. | Accepted by design | No: a device makes a new copy once the founding is finished, and one restored from any copy made since is not affected. | None: with no witness, nothing the device can read shows that they agreed. | none needed |

### What is sent and signed

The redeem text keeps its form and its fifteen keys. An owner the log names sends as `owner_key` the
key whose digest the log's newest establishment event committed to for it, and as `owner_next_key`
and `owner_next_post_quantum_digest` the next generation's. A person brought in sends its first
owner key and the next generation's. `owner_after_next_key` and
`owner_after_next_post_quantum_digest` are sent empty: a ceremony is one rotation, so there is no
second one to commit to. The organisation refuses an owner the log names who redeems as another
identity, or reveals a key whose digest is not the first of the pair the log lists for it. A
person brought in also sends, beside the redeem text and not in it, the statement binding its owner
keys to the organisation at the event the ceremony starts from (`owner_binding`) and its owner
identity's signature over it (`owner_binding_signature`), as ADR-087 Amendment 6, rule 6, gives
them; the organisation refuses one that does not bind the keys sent.

### Which owner key comes next

As Amendment 2 says, it is read from the organisation's log. The `generation` a front end gives when
it asks the device to sign (`POST /api/redeemed-invites/ceremony-signature`) is 0, the only stage,
and the device refuses any other. The device answers with its signature and the place it signed at
(index, ondex, or current-only), which the front end checks against the terms. It signs only a
rotation ADR-087 Amendment 6's rule 6 allows, and a rotation that names a new machine key only with
the machine's attestation of that key, which the front end passes on as `machine_offer`. The front
end passes on as `added` the owners its person agreed to bring in, each with the binding statement
that owner signed, the signature and that owner identity's key log, as the terms serve them
(`binding`), and the comparison code its person confirmed (`compared_code`). The device signs a
rotation that brings in exactly those owners, each listed with the key and pair the statement
names (ADR-087 Amendment 6, rule 6).

### Amendment 3's limits

- *An organisation the inviting core founds itself is named and not anchored:* closed. An
  organisation is founded only by the exchange (ADR-087 Amendment 6, rule 11).
- *An invite minted after the organisation has an identity is redeemed as the person's identifier
  with the organisation:* closed. It is redeemed as the owner identity above.

## Amendment 6 (2026-12-15): ownership and employment are separate

**Status:** Accepted. **Amends:** the Decision's consequence "Employees are credentials, not
delegations".
**Relates to:** ADR-032 (an identity can name who owns it, and what the owners must sign),
ADR-045 Amendment 4 (the Employee Authorization schema), ADR-050 (a controller approves an
employee).

### What changes

The Decision says employees are credentials the operating identity issues, and that owners are
needed only for what changes the organisation itself. It did not say how the two relate. This
amendment does:

- **Being an owner of an organisation does not make a person its employee, and being its
  employee does not make them an owner.** One person may be either, both or neither. An owner is
  named in the organisation's key log (ADR-032); an employee holds an Employee Authorization the
  organisation issued. Neither is evidence of the other.
- **An owner change issues no Employee Authorization and revokes none.** Adding, removing or
  rotating owners is an owner action (ADR-032, "What the owners must sign"); issuing and revoking
  an employee's credential is not. A person brought in as an owner who is also to be an employee
  is made one by the ordinary path, and an owner who is removed keeps any Employee Authorization
  they hold until it is revoked on its own.
- **An appointment of an employee signed by an owner is checked against the key that owner had
  in force when it was signed, and stays valid after that owner is removed.** Removing an owner
  ends what they may sign from then on; it does not undo what they signed while they were one.
  A verifier reading an appointment later checks that its signer was an owner, and the key it
  used was that owner's key in force, at the time of signing, never against the current owner
  list.

Which people an organisation makes employees, and whether its owners are among them, is the
organisation's choice. The protocol sets no rule about it, and no verifier relies on one.

### Limits

- **Owners and employees are kept on one roster.** The redeem of an owner's invite, at a founding
  or a ceremony, writes the person onto the organisation's employee roster as an active entry
  marked as a signer. So a membership source that admits active roster entries admits an owner
  as it would an employee, and an owner removed by a ceremony stays an active entry. No Employee
  Authorization is issued for them. Known fix, not built: owners are kept apart from the employee roster, and a
  membership source that admits employees reads only employees.
- **No appointment is signed by an owner yet.** An employee is approved by a controller of the
  organisation's Identity Agent (ADR-050), and the Employee Authorization names no appointment
  and no owner. So a verifier cannot tell which owner, if any, appointed an employee, and the
  rule above has nothing to check until owners sign appointments. Known fix, not built: an
  appointment an owner signs, given with or named by the credential it authorises.

## Amendment 7 (2026-12-21): an invite is signed by the organisation it names

**Status:** Accepted. **Amends:** the `sign_org` vouch of the Decision and of Amendment 5, and how
an invite to be employed (`add_employee`) or to own (`sign_org`) is authenticated.
**Relates to:** ADR-087 Amendment 6 (an organisation's key log lists its machine's key).

### What changes

Two parties meet at an invite to an organisation that exists: the organisation asking and the
person answering. Amendments 1, 2 and 5 have the person prove their half. This amendment has the
organisation prove its own, and has the person's agreement name the invite it answers.

### The organisation signs its own invite

An invite that names an organisation is signed by that organisation, with the key in force in its
own key log that its Identity Agent holds (ADR-087 Amendment 6). `signer_oobi` is the
organisation's own address, the same as `org_oobi`, and the identifier it names is `org_aid`. The
base layer checks `sig` against the key the log served at `signer_oobi` establishes, as for any Ask.

The person's Identity Agent refuses, before anything is shown and again before it acts:

- either invite, where `org_aid` is not an identifier (letters, digits, `-` and `_`), or its
  `invite_token` is not of the same form;
- an `add_employee` invite that names no organisation, or whose `signer_oobi` is not its
  `org_oobi`, or whose signer is not its `org_aid`;
- a `sign_org` invite that names an organisation and gives no `org_aid` or `org_oobi`, or whose
  `site_aid` and `site_oobi` are not its `org_aid` and `org_oobi`;
- a `sign_org` invite the organisation it names did not sign, unless the next section allows it;
- either invite, served from anywhere but the address its `org_oobi` is under: an invite at
  `{base}/i/{token}` gives `{base}/public/oobi/{org_aid}`, path included. The redeem is sent to
  where the invite was served, and an inviting core serves its invites and its key log from the
  one address it is reached at, so an invite the organisation signed is answered only there.

This is proved the way every identifier here is: by the key its key log puts in force. An invite is
one act of the organisation and lends nobody authority, so it carries no credential. A rotation that
changes the key that signed it retires that key: an invite still open then is refused, and a new one
is made.

**The signature proves the organisation's identifier, not its name.** `org_name` and `org_logo` are
the organisation's own word: anybody can make an organisation and give it any name. The consent
screen says so, unless the person themselves added or accepted that identifier as a contact, under
that very name. A contact made by a sign-in or by an earlier invite does not count.

The organisation is kept as a contact only once its key log is verified, only on an invite it
signed, and only as the identifier it signed as.

An Ask reads one way. The base layer refuses, for every action, an Ask in which an object gives a
key twice or gives two keys that differ only in case: its readers would otherwise not agree on
which was meant, and what an action acts on is what the signature was checked over.

The person's identifier for an employer is made for the organisation that signed, never for the
site the invite names. An organisation with no identity mints no `add_employee` invite, and one
that cannot sign keeps none: `POST /api/employees/invites` answers `409 Conflict`. A project that
keeps a roster of its own has the core sign its employment invites (`SignEmploymentInvite`), because
only the core holds the organisation's key.

An invitation to found (Amendment 3) names no organisation and has none to sign it. It is signed,
as before, by an identifier made for that one use, and stays the inviter's word, which the person
is told.

### An invite to an owner the organisation's log already names

An organisation whose machine is lost, or is being restored, has no key to sign an invite with:
its owners are asked by the machine that would replace it, which holds none of the organisation's
keys (ADR-087 Amendment 6). Such an invite is signed by an identifier made for that one use, and
the relationship is proved from the other side: the person's Identity Agent verifies the named
organisation's key log and answers only where that log names, as an owner, an owner identity the
device holds. It makes no identity for the organisation and brings nobody in on such an invite,
and the consent screen says the organisation's own key did not ask. The owner's device then signs a
rotation that names a new machine key only where somebody with standing proposed that key
(ADR-087 Amendment 6, refused otherwise as `machine_key_not_proposed`). A person the log does not
name is refused, so a person is brought in only by an invite the organisation signed.

The inviting core signs as the organisation whenever it is that organisation and holds the key in
force, and otherwise as above.

### The agreement to own names its invite

The vouch a person signs at an invite to own an organisation that exists is the exact bytes of
this JSON object, with keys in this order and no spaces:

```
{"action":"sign_org","invite":"…","name":"…","org_aid":"…","signer_aid":"…","v":"VOUCH1"}
```

`invite` is the lower-case hex SHA-256 of the invite's token, as in a founding vouch. The
inviting core checks the vouch at the redeem, before anything is recorded: it refuses one that is
not this text for the organisation the invite's own record names, the invite redeemed, the identity
redeeming and the name the redeem gives, or that the key the redeem proves did not sign. A refusal
is `403 Forbidden` and the invite is handed back.

A name is shown on an owner list as before, from a vouch whose signature, `signer_aid` and
`org_aid` check out; `invite` is not read there.

### Who proves what

| Relationship | The organisation's proof | The person's proof |
|---|---|---|
| Employment | Its signature on the invite | The redeem gives their identifier for this organisation, and the organisation approves each employee before they are admitted |
| Ownership of an organisation that exists | Its signature on the invite | The signed redeem (Amendments 1, 2 and 5) and a vouch naming the invite |
| Ownership, asked by a replacement machine | Its verified key log already names this owner | The same |
| Founding | None can exist yet, and the person is told so | The signed redeem and the founding vouch (Amendment 3) |

### Versions before and after this amendment

| The organisation's Identity Agent | The person's | What happens |
|---|---|---|
| Before | After | An employment invite is refused before it is shown, and so is an ownership invite, unless the organisation's key log already names the person as an owner. The person is told to ask for a new invite once the organisation's Identity Agent is updated. An owner the log names is shown it, and told that the invite does not prove who is asking, and to continue only if an owner started it. |
| After | Before | An employment invite works: the earlier version checks the signature as it always did. An agreement to own is refused at the redeem with `403`, saying that the device that scanned it is to be updated, and the invite can be used again. |

Nothing is accepted in the earlier form.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| The signature proves the organisation's identifier and not its name or picture. | Needs research | Partly: the invite cannot give another organisation's identifier, and the name beside it is the inviter's word. The screen says so with this amendment. | What proves a name: a credential from an issuer the person accepts, or a proved web domain. | tracked |
| The organisation's key in force is read from the log its address serves, without asking its witnesses for a newer event, as ADR-087 states for an owner identity's log. | Not built yet | Partly: the signature is by a key that log puts in force. | Ask the witnesses, as ADR-087 says. | tracked |
| An organisation whose key log lists no machine key, or whose Identity Agent does not hold the key in force, employs nobody and brings no owner in until its owners have named a machine (ADR-087 Amendment 6). | Accepted by design | No: nothing held there can say an invite is the organisation's. | none, because that is the point | none needed |
| Versions from before and after this amendment refuse each other's invites or agreements, as the table above says. | Goes away on upgrade | No, once both ends are updated. | Update both ends. | none needed |

## Amendment 8 (2026-12-23): nobody becomes an owner without giving a backup key

**Status:** Accepted. **Amends:** the redeem of Amendments 1, 3 and 5, and the requests of ADR-038
Amendments 2 and 3. **Relates to:** ADR-029 (what an owned Identity Agent seals its backups to).

An organisation cannot open its own backups: each is sealed to a key that every owner's device makes
and gives it (ADR-029). So a backup key is part of becoming an owner. It is the public half of a key
the device makes for that one organisation. It is not the owner's recovery words, which never leave
the owner's own device.

### What changes

Three requests must give a backup key with its owner bytes, and are refused where either is missing:

| Request | The key is in |
|---|---|
| The redeem of a signer invite: to found, to be the first owner, or at an ownership ceremony | `backup_seal_public_key_b64`, `backup_seal_owner_bytes_b64` |
| `POST /api/pairing/prepare`, which founds a machine | `backup_seal_public_keys_b64`, `backup_seal_owner_bytes_b64` |
| `POST /api/pairing/replace`, which puts a machine in a lost one's place | the same |

- **The refusal is `400 Bad Request`, before anything is made or used up.** No owner is sealed, no
  acceptance or roster entry is written, the invite is not spent and the machine's offer stands. So
  the same person tries again with the same code.
- **It says what to do:** update the Identity Agent on the device that scanned the code. The redeem
  answers in plain text, which that device shows. The two machine routes also give the code
  `update_needed`.
- The check is made in `AcceptFoundingSigner`, where the invite is spent, so a project that mounts a
  redeem route of its own has it too.
- A machine refuses more keys than a restore tries (64).

**A founding is answered as done only once the key is recorded.** The owner is sealed first, and once.
Where the key then cannot be written, the redeem is answered `500`, and the founder's next redeem,
proved as Amendment 3 says, records it, and with it the founder's key log as a first redeem does. That
adds nothing else to what Amendment 3 lets a repeat write, and is done only while no key is recorded.
A machine's commit does the same: the founding stands, the exchange is not finished, and the machine
records the keys when the commit is sent again, within a minute by itself, or when it next starts. Keys
that an ownership ceremony recorded in the meantime stay.

### Limits

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| The organisation cannot tell whether the owner can open what is sealed to the key. | Not built yet | Partly: a device that gives a wrong key is taken at its word, and the owner finds out when they restore. A wrong key harms only what that owner can open. | The owner's device compares the key recorded for it with the one it makes, straight after this. | tracked |
| An owner who agreed before this amendment, or is carried forward when a machine is replaced, may have no key recorded. | Not built yet | No: nobody new is added to them. | Their device gives the key with no ceremony. | tracked |
| Where an organisation that already exists seals its first owner by an invite, and then cannot write the key, the redeem is answered as done and the failure is only logged. | Accepted by design | No: this is a disk that fails between two writes. A second redeem there is refused because an owner is sealed, so an error would leave the owner on no roster. | The limit above has the same fix. | tracked |

## Amendment 10 (2026-12-31): an answer to an employee invite proves who sends it

**Status:** Accepted. **Amends:** Amendment 7 (the person's proof at an employment invite).

An answer to an employee invite (`POST /api/employees/invites/{token}/redeem`) carries:

- `key_log`, the key log of the identifier in `pairwise_aid`, in the form of `owner_kel` (Amendment 1);
- `signed_at`, in RFC 3339; and
- `signature`, by the key that log puts in force, over this text, written as Amendment 1 writes a redeem's:

```
{"invite_token":"…","name":"…","oobi":"…","org_aid":"…","pairwise_aid":"…","role":"redeem_employee_invite","signed_at":"…"}
```

The organisation checks it before anything is recorded, with the check an owner's redeem takes, and puts
the log to the witnesses it names, with the concession Amendment 1 states. It refuses with `403` an answer
that does not prove its identifier, or that was signed more than five minutes from its own clock: an
employee invite may be for several people, so its use does not end it, and its code alone keeps no answer
fresh. A refused answer does not use the invite. Where no key log can be checked, the answer is `503`.

An invite adds somebody new and changes no row on the roster. Somebody waiting who answers again is told
they are waiting. Somebody active, declined or removed is answered `409`; an approval brings a removed
person back, an invite does not.

In the table "Who proves what" of Amendment 7, the person's proof of employment becomes: the signed answer,
and the organisation approves each employee before they are admitted.

| The organisation's Identity Agent | The person's | What happens |
|---|---|---|
| Before | After | The invite works as it did. |
| After | Before | Refused with `403`, saying to update that device. The invite stays open. |

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| Whoever holds the link can answer with an identifier of the holder's own, under any name. | Not built yet | No: the organisation approves each person before admitting anybody. | An invite addressed to one known contact. | tracked |
| An earlier version of the Identity Agent can't accept an invite from an updated organisation. | Goes away on upgrade | No: the person is told to update, and the invite stays open. | Update that device. | none needed |
| Where an identifier names no witness, or its witness cannot be reached, nobody can confirm that its key log is whole. | Accepted for now, as at an owner's invite | No: the organisation approves each person before admitting anybody. | Name a witness that can be reached when the identifier is made. | tracked |
| The photo isn't signed. | Not built yet | No: no check reads it. | Sign its digest. | tracked |
| The signed answer isn't kept after it was checked. | Not built yet | No: it is checked before anything is recorded. | Keep it with the entry, as an owner's agreement is. | tracked |
