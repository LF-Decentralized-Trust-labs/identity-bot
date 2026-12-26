# ADR-031 — Who witnesses what

**Status:** Accepted
**Date:** 2026-07-29
**Amended:** 2026-12-26: the witnesses an operator lists are of two kinds, those that may be chosen and those that may only be found (see "Amendment 2" at the end)

## Context

Witnesses observe an identity's key events and issue receipts. Their value is
duplicity detection: an identity whose events nobody receipts can present two
different histories to two different people, and nothing in the protocol notices.

Witnessing here is peer-to-peer by design. Every Identity Agent witnesses its
contacts, so most people's witnesses are people they already know — no third
party, no cost, and no operator whose business the network depends on.

Two problems sat underneath that design.

**A new identity has no contacts.** The gap is one of ordering rather than
principle: the moment an identity is most worth witnessing — inception, when its
keys are established and the log's first entry is written — is the moment it has
the fewest people to ask.

**A pairwise AID cannot use contacts at all.** A separate AID per relationship
exists so that two counterparties cannot tell they are dealing with the same
person. But **witness lists are public** — the witness set is named in the
inception event itself. So the set is an identifier in its own right. Two
pairwise AIDs naming the same distinctive handful of friends are trivially
linkable to one person. Separate keys and separate relay URLs buy nothing if the
witness list rejoins them.

The eligibility rule already refused contact witnesses on pairwise AIDs, which is
correct. But on a fresh identity it refused *everything*, because no commercial
witness was enrolled as a contact yet. The result was that the AIDs used for real
relationships — the ones that actually matter — had no witnesses at all.

## Decision

**A small bootstrap pool covers a new identity until it has contacts of its own.**
Bootstrap witnesses are appended, never preferred: an identity with enough
contacts leans on those, and the bootstrap contribution shrinks to nothing on its
own as contacts accumulate. A contact who happens to also be in the pool is
counted once, not twice — counting it twice would inflate the threshold while
adding no independent observer, which is worse than a smaller honest pool because
it looks stronger than it is.

**A root identity designates exactly one bootstrap witness endpoint.** One default
witness service is one provider and one endpoint (the owner's ruling of
2026-10-15). The provider marks that endpoint as its default, so every
reselection for an identifier lands on the same one; it serves for the life of
the identity until a rotation changes it, and the inception records the matching
threshold. The other witnesses a provider lists stay resolvable, so an identity
that already designates one keeps reaching it and is finalized against its own
threshold. If the default cannot be confirmed at founding, the founding result
says it was not designated and why; a witness is added later by a rotation.

**A pairwise AID takes commercial witnesses only, permanently.** A commercially
operated witness serves a large population, so naming one says almost nothing
about who you are — a large anonymity set rather than a fingerprint.

**A pairwise AID with no commercial contacts takes exactly one bootstrap witness.**
One rather than several: it needs an observer that will notice duplicity, not a
quorum. Each additional witness is more correlation surface bought for
availability that a single relationship does not need.

**Which one is chosen by hashing the AID.** Sending all of somebody's pairwise
AIDs to one operator would hand that operator the contact graph in its own logs.
Spreading the choice across the pool by AID keeps it stable for any given AID — so
an event always goes to the same place and a receipt can be chased — while no
single operator sees more than its share. The hash is a bucketing function, not a
security property, and does not pretend otherwise.

**An identity that exists publishes only to the witnesses its key log names.** The
owner's contacts and the provider's list choose witnesses when an identity is made
or a rotation changes them. After that, its key events, its registry events and
the records of where it is reached go to the witnesses in force in its own log and
to nobody else, whatever the list holds by then. Whoever looks the identity up
asks only the witnesses it names, so a copy held elsewhere would serve nobody. An
identity whose log names no witness publishes to none, and while a log cannot be
read nothing of it is sent. A contact who becomes a witness is sent the
identity's events once a rotation names it.

## The part that inverts

Everywhere else, the intent is that a person's own contacts **displace**
commercial witnesses as they accumulate. Peer witnessing is the design; depending
on somebody's business is the thing being grown out of.

On a pairwise AID that instinct is exactly wrong, because there the contacts are
what leaks. Peers never displace commercial witnesses on a pairwise AID, however
many of them there are. This is the single place the two principles conflict, and
privacy wins, because peer witnesses are the thing that breaks unlinkability.

A test states this outright rather than leaving it to a comment, so that relaxing
it has to be a deliberate act.

## Consequences

- A new identity is witnessed from inception rather than from whenever it happens
  to acquire contacts.
- Pairwise AIDs get duplicity detection they previously did not have.
- The bootstrap pool's operators see the pairwise AIDs routed to them. This is
  the residual cost, reduced but not eliminated by spreading across the pool; it
  is accepted because the alternative — contact witnesses — is a worse leak, and
  the further alternative of no witness is no detection at all.
- A witness set is written into a signed inception event and is therefore
  permanent for that AID. Changing this policy later does not change AIDs already
  incepted under it, which is why it is settled now rather than deferred.
- There is a lasting reason to keep a commercial witness even after contacts are
  plentiful, and it is not availability. A professionally operated witness is
  systematically run, which makes it badly placed to do any one person a favour:
  bending the rules would mean changing a process and staking a business on it. A
  friend's agent offers a different assurance, held for different reasons. Both
  together are worth more than either alone.

## Alternatives considered

**Contact witnesses on pairwise AIDs.** Free, scales with the network, and needs
no operator. Rejected: the witness set is public, so a distinctive contact set is
a fingerprint that links otherwise-unlinkable AIDs. This is a break rather than a
trade-off.

**Three bootstrap witnesses on pairwise AIDs, matching root.** Better
availability. Rejected: triples the correlation surface to buy redundancy a single
relationship does not need.

**One fixed bootstrap witness for all pairwise AIDs.** Simpler and needs no hash.
Rejected: that operator could reassemble the contact graph from its own logs.

**No witnesses on pairwise AIDs at all.** Maximum privacy. Rejected: it leaves the
AIDs used for real relationships with no duplicity detection, which is the failure
witnessing exists to prevent.

## Amendment 1 (2026-12-05): an owner identity is always witnessed, and a restored witness is a new one

- **An owner identity is handed out only once a witness holds its founding.** The identifier an
  owner's device founds to own a machine is relied on by that machine for as long as it runs, and an
  unwitnessed log can be forked with nobody positioned to notice. With no witness to name, or none
  that holds the founding within the wait, no owner identity is handed out and the answer is
  `owner_identity_needs_a_witness` (ADR-089 Amendment 1). Other one-relationship identifiers are
  witnessed where a witness can be named, as before.
- **A restored Identity Agent witnesses with a new key.** Its witnessing key is never carried in a
  backup: a witness restored from one has forgotten what it saw since, and with its old key could
  receipt a second event at a place where it had receipted one. Identities that named its old key
  name its new one only after they rotate to it.

## Amendment 2 (2026-12-26): a witness may be listed to be found and never chosen

- **The pool becomes two.** The bootstrap pool above is, as before, the witnesses that may be
  **chosen**: what a root identity's default, a one-relationship identifier's one witness and the
  report on designation drift are taken from. A second, wider pool is the witnesses that can be
  **found**: those, and the ones listed only to be found. It is read where somebody has already named
  a witness by its key: to check a presented log, an invitation's organisation or a credential, to
  restore, to judge the witnesses of a founding an owner's device anchors, and to send an identity's
  events to the witnesses its own log names. An identity delegated by one that names such a witness
  may name its delegator's witnesses, as it does any others.
- **The word is `witness-lookup`, and it means the role: found, never chosen.** It does not mean
  "development", "test" or "less trusted". What an entry is for is said by the file it comes from,
  and may later be said by a state in the registry. The word keeps this meaning for good, so an entry
  can move to another registry unchanged. An entry marked as the default gains nothing by it, and a
  witness listed under both words is one that may be chosen.
- **Only a development build acts on it.** A development build (ADR-043) ships three test witnesses
  under the operator id `development-witnesses` and finds them without being told. A production build
  does not load that file and treats the word as one it does not know, in a file of the owner's or in
  an entry the owner adds: such an entry is kept, and neither found nor chosen. A production build
  may act on the word once entries carry a state that it checks, and not before.
- **The owner's word is still the last.** An entry of the owner's with the same id replaces the three
  whole, in a development build as in any other; one added while the Identity Agent runs lasts until
  it restarts. An entry of the owner's that says `witness` is a witness of the owner's own choosing,
  and may be chosen, whatever its id.
- **No address of a witness that may only be found is kept on disk.** Only the list says where it is,
  so a production build started on a data folder that a development build used does not call it. That
  it was told of the rotation that removed it is kept, as for any witness. This holds while only a
  development build acts on the word, and is decided again when a production build does.
- **A test finds every reader of either pool**, and of the registry itself, in the source and fails on
  one that nobody has said chooses or finds. A function that hands such witnesses on under a name of
  its own is followed only where the test names it. In doubt a reader chooses: a finder that reads too
  little fails to find, and a chooser that reads too much writes a witness into a founding for good.
- **There is no list of refused witnesses.** It would stop nobody, since anybody can run a witness of
  their own with a new key, and an identity founded in a development build could then not even rotate
  in a production one.

| Limit | Kind | Does it stop this change doing its job? | Fix | Task |
|---|---|---|---|---|
| A development build still chooses the public witnesses for the identities it founds. | Not built yet | Partly: a test can name the three, and does not come to them by itself. | Development builds choose from test witnesses that are never emptied. | tracked |
| A file of the owner's that lists a test witness as `witness` makes it one that is chosen, in a production build too, and nothing warns. The address of that witness is then kept in the data folder as of any witness, and stays there when the file is removed. A test that leaves such a file in a data folder does this by accident. | Accepted for the owner's own choice; the accident is a matter for the tests | No | A test that writes such a file removes the data folder when it ends, also when it fails. | tracked |
| An identity that names one of the three goes on naming it when a production build runs it. That build can rotate it, and does not find the witness to send it the event. It also does not restore that identity's backup when too few of the identity's witnesses can be found. | Not built yet | No: only identities made for tests name them. | An owner can change the witnesses an identity names. | tracked |
| A development build finds the three by the keys it was built with. If one gets a new key, builds made before look for the old one. | By nature | No | Update the build. | none needed |
| The three are run by one operator, so they show that the software works with several witnesses and not that the witnesses are independent. | By nature | No | None needed for tests. | none needed |
| What the three confirm holds only since they were last emptied. An emptied witness has forgotten the later events of an identity, so somebody who still holds one of its old keys can give it a shortened log, and it confirms that one. | By nature: they are for tests and may be emptied at any time | No: only a development build asks them, and only about identities that name them. | None needed for tests. An identity that matters names other witnesses. | none needed |
