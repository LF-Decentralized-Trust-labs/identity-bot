# How an organisation's owners change its keys

The key log of an Identity Agent with owners, an organisation, lists the key of
the machine that runs it and one key for each owner, and commits to each
owner's next keys. Only the owners can change those keys, and some of them can
do it while the others take no part. This is KERI's partial rotation. ADR-087,
Amendment 6, gives the rules and why; this page is the format, so another
implementation can build these events and check them.

Worked examples: `../../server/owners-rotation-vectors.json`, rebuilt byte for
byte from published seeds by `go test -timeout 20m ./server`
(`TestTheOwnersRotationVectorsHold`, which also has keripy 1.3.6 judge every
case where it is installed), and checked independently by
`../check_owners_rotation_vectors.py`, which needs the `blake3` module.

## Words

- **Owner.** An identity the organisation's log names in an owner seal
  (`owned.md`). Every establishment event names every owner again, in order.
- **Place.** The owner at place `j` (counting from 0 in the order the seals
  name them) holds key `k[j]`, or `k[j+1]` where the machine's key is listed
  first, and the digests `n[2j]` (classical) and `n[2j+1]` (post-quantum) of
  its next keys: its *pair*.
- **Index and ondex.** An indexed signature names two places. Its *index* is
  where its key is in this event's `k`. Its *ondex* is where, in the `n` of the
  establishment event before, the digest that key opens is. A key the event
  before did not commit to opens nothing and is signed *current only*.
- **Reveal.** An owner who takes part lists the key its pair committed to,
  which opens `n[2j]` of the event before, and lists a new pair.
- **Carried.** An owner who takes no part is listed with its key in force at
  weight `"0"` and its pair unchanged. It does not sign.

## What each event lists

| Field | Value |
|---|---|
| `k` | the machine's key, then each owner's key in owner order. A hand-over lists no machine key |
| `kt` | the machine's key alone: `"1"` for the machine and `"0"` for each owner. In a hand-over with no owner carried, the count of owners who must sign, in hex; with an owner carried, `"1/T"` for each owner who takes part and `"0"` for each one carried, `T` the threshold (`"1"` where `T` is 1). Where more than `T` take part the weights add up past 1, which keripy 1.3.6 and keri-go accept: `["1/2","1/2","1/2","0"]` in `handed-over-three-of-four-weights-past-one` |
| `n` | each owner's pair, in owner order. Never a digest of the machine's key |
| `nt` | one group per owner over its two digests. Where every owner must act, one clause per owner, `[["1","1"],…]`; where `T` of more owners must act, `[{"1/T":["1","1"]},…]`. KERI writes a single clause flat, so one owner is `["1","1"]` |
| `a` | an owner seal for each owner, in owner order, and nothing else |
| `bt`, `br`, `ba` | the witnesses are not changed by the owners |

Either digest of a pair stands for its owner in `nt`: the group `["1","1"]`
is met by either. A classical key opens only the classical digest, so an owner
acts today by revealing its classical key.

## Where each signature goes

- The machine signs at its index, current only.
- An owner who reveals signs at its new index, with the ondex `2j'`, where `j'`
  is its place **in the event before**. Where an earlier owner is removed the
  two differ: in `an-earlier-owner-removed` the remaining owner's key is at
  index 1 and its digest at ondex 2.
- An owner brought in signs current only: nothing committed to its key.
- A carried owner does not sign. Its key in force opens none of the digests
  the event before lists, so a signature by it would count for nothing toward
  `nt` (`a-carried-key-does-not-count`).

## What a verifier accepts

For each rotation, in order: the event follows the one before (identifier,
`p`, sequence number), every signature that verifies counts at its index, and
those at an ondex count there only where the key at their index opens that
digest. The rotation is accepted where the indexes meet its own `kt` and the
ondexes meet the `nt` of the establishment event before. A signature that
does not verify counts for nothing; one naming a place the event does not
have is refused. The thresholds are read as KERI reads them: a hex count, a
clause of weights reaching 1, several clauses all reaching 1, and a group
`{"w":[…]}` worth `w` where its own weights reach 1. A weighted threshold
gives one weight to each key it is over, a group's places each counted: `kt`
to each of `k`, and `nt` to each of `n`. An event that gives more is refused
(`a-weight-with-no-key`), as keripy refuses it. One that gives fewer is not
made by these rules, and a checker of these vectors refuses it too. No key or
next digest stands at two places of one list: keri-go refuses an event that
lists one twice, and keripy 1.3.6 accepts it
(`TestAKeyListedTwiceIsRefusedByKeriGoAndAcceptedByKeripy`), so these rules,
not keripy, keep it out.

## What the vectors do not show

- No witnesses: `b` is empty and `bt` is `"0"`, so the vectors are about the
  controllers' signatures alone.
- No post-quantum key opens its digest. The post-quantum digests are stand-ins
  made from published seeds (`post_quantum` in the file), because no
  implementation here signs a key event with ML-DSA-65 yet.
- The rules an owner's device holds a rotation to before it signs (ADR-087
  Amendment 6, rule 6) are not here: a log KERI accepts can still be one no
  owner's device would sign.
