# ADR-076: A Signed Measurement List Is the Policy, and the Owner May Add to It for One Adoption

**Status:** Proposed (2026-11-12)
**Date:** 2026-11-12
**Deciders:** to be decided; the list is built, no released version depends on it
**Amended by:** ADR-078, which replaces how the list is vouched for and delivered (decision 5's file and `AGENT_MEASUREMENT_LIST_FILE`, and "checked against a publisher key pinned in the build"): the list is a credential anchored in a pinned publisher identity's key history, sent to `POST /api/measurement-list`. The rest of this ADR stands.
**Builds on:** ADR-035 (what a verifier can check for itself: which measurement to accept is the reader's policy)

---

## Context

A launch measurement says what a machine booted. Whether that is software an owner accepts is the owner's policy, and it cannot come from the machine being checked. The core takes that policy from a signed list of measurements (`identity-agent-core/measurementlist`, checked against a publisher key pinned in the build; superseded by ADR-078), with `AGENT_ACCEPTED_MEASUREMENTS` as a bootstrap for before any list exists.

`POST /api/pairing/adopt` also accepts `accepted_measurements`: values the owner names for that one adoption. The question is whether that survives once a list has been accepted.

## Decision

1. **A verified list is the whole standing policy.** Nothing is added to it from the environment.
2. **Once a list has been accepted here, the bootstrap is never used again.** A corrupted, missing, older, expired or wrong-key list means no box is accepted, and the refusal says why.
3. **The owner's `accepted_measurements` on an adoption request is kept, after a list has been accepted too.** It is the owner's own statement on an owner-only route, not something a box, a browser or the list's publisher can supply.
4. **It can only add, and only what the owner named.** The adoption test is "the standing policy, or exactly these values" (`acceptableOrOwnerNamed` in `identity-agent-core/server/measurement_policy.go`). It is not stored and changes no policy for any other request. When the list is refused, the policy is empty, so only the named values are accepted; the bootstrap, the older list's entries and every other value stay refused. It does not make a measurement trustworthy; it records that the owner chose it.

5. **The core decides; an app only supplies the list.** *(The delivery described here, a file the core reads and a key it checks against, is superseded by ADR-078: the app sends a bundle to `POST /api/measurement-list` and the core checks it against the pinned publisher identity. The rest of this decision stands.)* An app that launches or embeds a core gives it the signed list itself, as the file named by `AGENT_MEASUREMENT_LIST_FILE` or, when that is unset, `measurement_list.json` in the data directory (`measurementListPath` in `identity-agent-core/server/measurement_policy.go`). The core checks it against the pinned key, its recorded floor, the expiry and each entry's window on every decision. An app does not send the measurements from a list it checked itself as `accepted_measurements`: that would bypass the floor, expiry and retirement and leave security as weak as the weaker of the two verifiers. `accepted_measurements` stays for an explicit owner action only (an image they built themselves), shown to them as such.
6. **The same sequence with different content is refused.** Once the list at a sequence is recorded, another list at that sequence is refused by the core's checker (the floors keep the digest of the list accepted at each sequence).

7. **A production build refuses a list that names a development image; the publisher is the gate for a list that does not say.** *(Amended 2026-12-22. This decision said the list has no environment field, so that the publisher alone was the gate. ADR-078's `list_version` 2 gives each entry an `environment`.)* A development instance of an image measures differently from a production one (its launch command line differs). An entry marked `development` refuses the whole list on a production build (`ErrDevelopmentEntry` in `identity-agent-core/measurementlist`), as every other fault in a list does: nothing on it is taken, and it raises no floor. A development build takes such a list. The build mode is fixed when the core is compiled (ADR-043). A plain list has no such field, so there a production client refuses a development instance only because its measurement is not on the list, and in a `list_version` 2 list the core cannot tell an entry wrongly marked `production`. The publisher must therefore still build the list only from production measurements, and must refuse any entry it is handed that is marked as development.
8. **A retired entry is not accepted, from the time it is retired** (`Entry.AcceptedAt`), whether it is retired for an update or revoked, and whatever its window says. A retirement that cannot be read holds at once. A machine that asks whether the image it runs itself is accepted is answered by the same rule, and so is an owner's device asked to sign a new key for an organisation's machine: a machine on a retired image changes its key after it is updated, not before.

What a publisher must know:

- A revocation meant to hold at once has an `at` no later than the list's `published_at`. A device's clock counts as no earlier than the newest `published_at` it has seen, so a clock set back can put off a retirement dated after that, as it can the end of a window.
- A refused list is refused with the revocations on it, and the list a device already held stays in force for up to an hour after it was last checked. A corrected list takes the next sequence: a core that accepted the first one, such as a development build, refuses another list at the same sequence.

## Consequences

- An owner who builds their own image can adopt it without waiting for the publisher's list, at the cost of vouching for it themselves. That is the owner's right over their own machine.
- The rollback protection binds everyone except the owner acting knowingly. Anyone who can call the owner-only route can already adopt any machine they like, so this adds no reach.
- Test: `TestTheOwnersNamedMeasurementOnlyAddsAndNeverLiftsAListRefusal` (`identity-agent-core/server/a_verified_measurement_list_replaces_the_bootstrap_test.go`). For decisions 7 and 8: `identity-agent-core/measurementlist/a_production_build_takes_no_development_image_test.go`, and `TestAProductionCoreRefusesAPublishersListOfADevelopmentImage` in `measurementlist/anchored` for the whole check.
