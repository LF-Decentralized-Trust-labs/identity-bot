# ADR-043 — A developer mode rooted in a separate trust anchor, not a mode flag

**Status:** Accepted — core mechanism implemented (see *What is shipped, and what is still to build*).
**Date:** 2026-10-18 (status updated 2026-10-19)
**Amended:** 2026-12-01: a development owner checks a machine launched for development on real sealed hardware against the hardware vendor's chain as well as the development root, and accepts it at any measurement, saying so; neither realm's owner founds on the other's machine (§2, §3; see "Amendment 1" at the end)
**Amended:** 2026-12-01: what a sealed machine's data key is bound to: the launch measurement and the guest policy, on the chip's own key; the guest-policy binding of section 4 is built (see "Amendment 2" at the end)
**Relates to:** ADR-011 (build versioning: development vs release builds), ADR-027 (hardware-gated signing key custody), ADR-028 (reporting what a machine can protect a key with), ADR-042 (how an Identity Agent is reached; the confidential-VM substrate)

## Context

Identity Agents prove their software to one another by attestation: a counterparty, a management surface, or
a peer wants evidence that the code on the other side is what it claims to be before it trusts it. That is the
right posture for production, and it is tested the right way — on real hardware. But it makes *functional*
development painful. To exercise an end-to-end flow — founding an identity, creating a delegated AI agent,
pairing, a login — every participant wants the others to attest, and attestation is exactly what a developer's machine
often cannot produce. Only some platforms can attest software legitimacy at all (a mobile platform with app
attestation, a confidential VM on a CPU with a hardware root of trust); a plain desktop cannot (ADR-028). So
an end-to-end functional test stalls on a chicken-and-egg: nobody will talk to anybody because nobody can
prove their software.

The obvious shortcut — a "developer mode" that turns attestation off — is correct in spirit and dangerous in
the naïve form. If the dev/prod distinction is a self-reported field ("I am a dev build, trust me without
attestation"), nothing stops a build from asserting it. That is bad anywhere, and it is worse here for a
specific reason: **this core is open source.** Anyone can clone it and recompile it with the production flag
set. A compiled mode constant is therefore not a security boundary against a determined party — it is at best
a convenience marker. A developer mode has to be built so that a dev build *cannot* be accepted by production
even though its source is public and recompilable.

Surveying how the confidential-computing field handles this (enclave SDKs and their simulation modes,
confidential-VM debug families, remote-attestation services) shows one consistent pattern: the dev/prod
boundary is never a self-assertion. It is always a credential the dev build *cannot forge* — either the
hardware stamps an unclearable debug marker into the signed attestation, or, where there is no hardware root,
the two sides are rooted in *different trust anchors* and each accepts only its own.

## Decision

### 1. Build-time mode, selecting a trust anchor — not a runtime flag

A build has a mode, `prod` or `dev`, fixed at build time (consistent with ADR-011's development-vs-release
distinction). The mode is a *build input* that selects the artifact's **trust anchor**: which signing
identity it carries, which roots it trusts, and — for a sealed instance — which measurement allowlist it
accepts. It also bakes in a visible `MODE` marker (UI, logs, provenance). The marker is defense-in-depth and
legibility; it is **not** the boundary. The boundary is the trust anchor.

### 2. Dev and prod are rooted in separate trust anchors; each trusts only its own

A production verifier carries production roots only, and refuses a machine attestation that carries the
hardware's debug marker. A development verifier carries the development roots, and the hardware vendor's
root only for a machine attestation that carries the debug marker, so a development machine on real
hardware is checked the real way; it accepts a development-root report only at the development measurement
(Amendment 1). So neither realm's owner founds on the other's machine: a dev-rooted peer, credential, or
measurement is simply not in a prod verifier's trust set, and a machine launched for production is not in a
dev verifier's — independent of any field anyone reports. Because the anchors are disjoint, a recompiled public-source
build claiming `MODE=prod` still presents a dev-rooted (or no) credential, and production rejects it on the
credential, not on the claim. Verification fails closed.

### 3. Two developer modes, by whether a hardware root is present

- **Mock / off** — on a machine with no hardware root (a desktop, CI). No attestation can be produced;
  separation rests entirely on the dev trust anchor the prod verifier does not carry. This is the mode that
  lets functional flows run on a developer's own machine.
- **Debug-attested** — on a confidential VM with a hardware root (ADR-042's substrate). Real attestation
  flows, but with the hardware's debug marker set, which a production verifier rejects; the build additionally
  uses a dev signing identity. Such a machine's measurement is not checked against a list: a development
  owner accepts its report at any measurement once it chains to the hardware vendor, and its answer says
  the measurement was not checked (Amendment 1). This keeps the attestation-*verification* code path
  exercised in development instead of only in production.

### 4. Non-interoperability holds at every layer — peer, service, and data at rest

A development-mode Identity Agent and a production one refuse each other as peers (§2). The same holds for shared services (a
production witness, relay, or tunnel accepts only prod-rooted callers; development uses its own
development-scoped instances) and for data at rest. Where a sealed instance derives its storage key from the
hardware, it must derive it so that a debug/dev instance *cannot* derive the production key — binding the
guest policy (including the debug marker) into the key-derivation request, so the hardware derives a
different key for a debug guest and the production key is simply unobtainable to it, and binding a mode tag into each record's authenticated
associated data, so a cross-mode record fails to decrypt cryptographically rather than by a check the code
could skip.
The first of these, the guest-policy binding, is built: Amendment 2 states what the key is bound to and
its limits. The mode tag in each record's associated data is not yet built.

### 5. Protocol-level domain separation for unattested clients

An unattested client (a desktop or mobile app in mock/off) has no hardware credential, and in a
decentralized-identifier system there is no central authority issuing it a client certificate. Its separation
from production is therefore not a certificate but three things together: a dev build defaults to disjoint
development roots, witnesses/watchers, and endpoints, so it never *accidentally* reaches production; every
signed event and handshake carries an environment domain separator, so a signature made in development is not
valid in production even if a key is reused; and any high-trust action (storage unlock, founding, anything
consequential) requires a genuine hardware attestation that an unattested build cannot forge. An unattested
client is thus untrusted-by-definition for anything consequential, and kept out of production by
default-isolation plus domain separation — not by a pretence that an open-source client binary can be pinned
to production.

### 6. Provisioning is authenticated

Creating an Identity Agent instance, or a delegated AI agent, is an authenticated operation, so that "which
mode, under whose authority" is established at creation rather than asserted afterward by an unauthenticated
caller.

## Consequences

- Functional development runs on any machine, with no attestation in the loop, and cannot touch production —
  the property that makes it safe is cryptographic, not a flag.
- Production attestation and the sealed-instance security model are unchanged; they continue to be tested on
  real hardware.
- Signing genuinely diverges by mode (a dev build carries a dev signing identity); this is an additional,
  free separation layer at the install/update channel.
- Development needs its own scoped infrastructure (development-rooted witnesses, relays, tunnels). A shared
  production service cannot be protected by a mode field.
- Deployments must hold production trust-root custody to a high bar (hardware-backed roots; multi-party
  control over minting, rotation, and release signing) and keep reproducible builds so a measurement maps back
  to source. These are deployment concerns; this ADR fixes only the protocol/core mechanism the modes rest on.

## What is shipped, and what is still to build

The core mechanism this ADR decides is now implemented in the core. Shipped:

- **Build-time mode (§1).** The `buildmode` package (`identity-agent-core/buildmode`) holds a
  compile-time `prod`|`dev` constant, default prod, set with
  `-ldflags "-X identity-agent-core/buildmode.rawMode=dev"`; it cannot be changed at runtime, and an
  unknown value stops the process at startup.
- **Mode-selected trust anchor (§2).** The software-update trust anchor is selected by mode — a dev
  build trusts development release keys only and a prod build production keys only, so neither verifies
  the other's updates (`update/trust_anchor.go`).
- **Two developer modes (§3).** Mock/off relaxes the fail-closed gates on a machine that cannot attest
  (founding, debug-attested adopt, root-key-at-rest stored unwrapped, enclave detection), each guarded by
  `buildmode.IsDev()` and logged loudly. Debug-attested introduces a **dev attestation root**
  (`secureenclave/snp_dev_attestation.go`): a dev build generates a structurally-real SNP report with the
  debug bit set, signed by a development attestation key the dev verifier trusts and a production verifier
  rejects (round-trip and prod-rejects-dev tests in `server/snp_dev_adopt_test.go`). A dev verifier also
  checks a report that carries the debug marker against the hardware vendor's chain, exactly as production
  checks a report, and refuses one without the marker (Amendment 1).
- **Authorisation does not differ by mode.** Who may do what — a controller's
  requests, an AI agent's capability calls — is decided identically in a dev and a
  prod build (ADR-050). The mode relaxes attestation and the gates that rest on it,
  never authorisation.
- **Test witnesses a development build finds (§4, service layer, in part).** A dev build finds three test
  witnesses without being told and never chooses one for an identity by itself; a prod build does not load their list
  (`provider/development/witnesses.json`, ADR-031 Amendment 2).
- **Peer non-interoperability (§4, peer layer).** A dev and a prod Identity Agent refuse each other as
  peers: OOBIs and contact handshakes carry a self-reported realm tag, and a cross-realm peer or contact is
  refused (`server/cross_realm.go`, the contact/pairing/first-contact gates). The tag rides the handshake
  envelope, not the signed KEL events — it is self-reported, so the refusal is the enforcement, not the tag.

Still to build (each lands with its own code and tests, and is not implied by this record): the turnkey
single-input build-and-deploy pipeline and standing development-scoped infrastructure (witnesses, relays,
tunnels, update channel — deployment concerns, §4 service layer); the mode tag bound into each record's
authenticated associated data (§4 data-at-rest layer; the storage key's binding to the hardware guest
policy is built, Amendment 2, and is provable only on sealed hardware); authenticated provisioning (§6);
and the visible development marker on mobile.

## Amendment 1 (2026-12-01): a development owner checks real hardware by the vendor's chain

**What changed.** Section 2 said a development verifier carries development roots only, and section 3
said a debug-attested development build uses a development measurement allowlist. Both are corrected in
place. When a development owner checks a machine's attestation report, before founding on it or at a
restore's look, it now:

- refuses a report without the hardware's debug marker, as `launched_as_production`. A machine should be
  launched with the marker for development and never for production (the limit below says what follows
  when a launcher does otherwise), and a development-root report always carries it;
- tries the development attestation root first, which needs no network. A report that root signed is
  accepted only at the development measurement, whatever the owner's list says;
- otherwise checks the report against the hardware vendor's chain, exactly as a production owner does:
  the same verifier, the same time limit, and the same answer when the vendor's certificate service does
  not respond, which is to wait, never to accept;
- accepts a report that chains to the vendor at any measurement. The owner's answer says so, and keeps
  saying so: every answer about the founding attempt carries `unchecked_measurement`, the measurement in
  hex, and a restore's look carries `measurement_not_checked`. The owner also logs it.

A production owner is unchanged: it refuses the debug marker and a measurement it has not accepted. So a
production owner accepts only a machine launched for production, and a development owner only one
launched for development, or the development root's own report: section 4's refusal between the realms
holds for founding and restoring too. A machine's side is unchanged: on sealed hardware it offers the
hardware's report in either build mode, and a development machine without one offers the development
report.

**Why.** A machine on real sealed hardware is attested by whatever launched it, against the hardware
vendor's chain and its expected launch measurement, before anybody may found on it. A development machine
there must therefore keep offering its hardware report, and a development owner, which trusted only the
development root, could not found on it at all. A development owner must be able to check that report.

**What this protects against, and what it does not.**

- *The measurement of a development machine on real hardware is not checked against any list.* Accepted
  by design. A development build's own attestation root is public in the source, so anybody can produce a
  report a development owner accepts, at the development measurement; a development owner never had a
  measurement guarantee to lose, and accepting any measurement the vendor's chain vouches for gives up
  nothing further. The owner's answer states it, so a person sees it.
- *The debug marker is set by whoever launches the machine, not by the software inside it.* A machine
  running a production build, launched with the marker by a careless or hostile launcher, is founded by a
  development owner, and its memory is open to whoever runs the hardware. A production owner refuses it.
  A known fix, not yet built: the machine's build mode bound into what it offers and checked by both
  sides, so a development owner refuses a production build however it was launched.

**This is a fact of the binary.** Which of the two an owner does is decided by the build mode, which is
fixed when the binary is built (section 1). No environment variable, setting or request field changes
it. What a data directory or database holds does not change it either: a founding attempt kept part way
is checked again by the core that resumes it before that core acts on it. Before the owner identity
anchors the founding, everything is checked again under the running build's rules, the vendor's chain
included immediately before anchoring, and one that no longer passes is refused before anything is
sent to the machine. After it anchors, what distinguishes the two builds is checked again (the report's
binding and the debug marker); one that fails is held, nothing given up, until the person abandons it,
which asks the machine first. The tests that
pin this read the mode's own source, and start a production core on a directory a development core
wrote, with every related setting at its most permissive and founding attempts kept in every state.

## Amendment 2 (2026-12-01): what a sealed machine's data key is bound to

Section 4 asks that a sealed machine derive its storage key so that a debug or development launch cannot
derive the production key. This states what the key is bound to, what that protects against and what it
does not.

**What the key is bound to.** A sealed machine's data volume is opened with a key the processor derives at
each boot and that is never stored. The request (AMD SEV-SNP firmware ABI, publication 56860 revision
1.54, tables 17 and 18) names the chip's own endorsement key, the VCEK (ROOT_KEY_SELECT 0, KEY_SEL 1),
and selects the launch measurement and the guest policy. The firmware always mixes in the VMPL (0 here),
the host data given at launch and the ID or author key given at launch (table 16). Image ID, family ID,
guest SVN and TCB version are not selected: the first three come from an ID block whose holder chooses
them, and the measurement already names the software. The key is the 32-byte DERIVED_KEY at offset 20h of
the response (table 19). A response that is not 64 bytes, or has a non-zero status or an all-zero key, is
refused, and the volume stays closed. The bytes the specification reserves before the key do not decide
it.

Naming the VCEK, rather than leaving the choice to the firmware, keeps the key this chip's own. Left to
the firmware, a VLEK would be used where one is installed: a key loaded onto a provider's machines from a
seed held by the manufacturer's key service, so not unique to one chip, and installing one later would
change the key. Where the host has disabled the VCEK for the guest or masked the chip key, the firmware
refuses the request and the volume stays closed. The key selector was introduced in ABI revision 1.54;
firmware older than that may refuse a request that sets it, and the volume then stays closed.

**What it protects against.** Any other launch, on this processor or any other: different software, or the
same software launched with a different policy (debugging allowed included), different host data or a
different ID block, derives a different key and cannot open the volume. Such a launch is refused with the
volume untouched. The identity is then reached by restoring it onto a new machine from its backup
(ADR-029). The key protects a volume that exists; at a machine's first launch, when no volume exists yet,
it is the owner's device, not the key, that judges the machine.

**The firmware level the key depends on.** The chip key is derived from chip-unique secrets and a TCB
version (the ABI's section 2.3). The specification does not name the level used for key derivation when no
TCB version is selected. The manufacturer's published firmware source for the Genoa processor family (the
AMD-ASPFW repository at commit 3ca6650d, `fw/psp_bl_uapps/sev_uapp/src/sev_mcmd.c`) derives the key from the
chip key held at the reported level, which the platform's operator sets at or below the committed level (the
ABI's section 8.6.2). On that family the key therefore changes whenever the reported level changes,
including at a firmware update that raises it, and returns if the operator sets the level back. The level a
volume is keyed at is the one the platform reported when the volume was sealed, which is not necessarily the
one an owner's device saw when it accepted the machine. A volume whose key changes this way is reached by a
restore. Other processor families are to be confirmed on hardware.

**The volume's header is checked before it is used.** The data device is supplied by the machine's host,
so the machine trusts nothing on it that it has not checked itself. Before any open it reads the volume's
LUKS2 header (both binary headers, the JSON metadata and the keyslot area) into memory and checks it as an
allow-list against what it formats: version 2 with correct checksums and two identical copies; every member
name spelt exactly as written; the launch keyslot, and the owners' recovery keyslot only with its record,
each encrypted with aes-xts-plain64 under argon2id at exactly the costs this software writes; one crypt data
segment with this software's cipher, sector size and offset; one digest binding those keyslots to it; no
requirements, no flags and no other token or object. Anything else is refused, and the device is neither
opened nor formatted. It then unwraps its own keyslot
from that checked copy, checks the result against the digest, and opens the volume with the resulting
volume key and the checked copy of the header, so what was checked is what is used. A change to the header,
such as adding the owners' recovery keyslot, or replacing it when the owners change (ADR-029 Amendment 15),
is made to a checked copy in memory, checked again, and only then written back to the device. A blank device, one whose whole header region is zero, is formatted with
this software's parameters and then checked in the same way; a device that is neither blank nor carries a
header is left as it is. The data directory is accepted only on the mapping the machine opened this way in
the current boot. The image activates no swap and mounts no partition its host offers, and the volume is
not opened while any swap area is active, so keys held in the guest's memory are not written to a disk the
host supplies.

**A development machine.** A development machine is launched with the guest policy's debug bit set, so
its host can read and write its memory, and binding its volume to its software protects nothing on it. A
development build therefore seals its volume with a different key: the guest policy and the TCB version
selected, the measurement not selected, the TCB version named as 0, under its own purpose string. Every
development image launched with the development policy on one processor derives it, at any firmware level,
so a development machine keeps its volume, and its identity, when it is moved to a newer development image
or its host's firmware is updated. The firmware always mixes in the field selection itself (ABI revision
1.58, table 18), so this key differs from a production key even under the same policy; the policy, with its
debug bit, is mixed in as well, and the purpose strings differ, so it never equals a production one. Only a development build has the
code that asks for it, behind a build tag the release pipeline sets only for development builds, and it
refuses unless the machine's own attestation report says its host may debug it. A development volume
made by an earlier release is moved to this key once, at its first boot on a development build of this
release: its volume key and its data are kept, its header is rewritten in the shape above, and its owners'
recovery keyslot, whose secret only the owners hold, is added again by the Identity Agent when it starts, to
the owners' keys it seals its backups to. That move is removed in the next release.

**A requirement on whoever launches a sealed machine.** The host data given at launch is always mixed into
the key (table 16). A machine must be given the same host data at every launch, or none at every launch, or
its volume will not open. The same holds for the ID block. The whole guest policy word is bound, not only its debug bit: its ABI
version, SMT, single-socket and every other bit. A launcher that changes the policy it launches with, for
production or for development, leaves every volume made under the old policy unopenable.

**What it does not protect against.**

- *The same software, launched the same way on the same processor by its operator,* derives the same key
  and opens the volume. The software itself then stands between the operator and the data. Accepted by
  design: it is what lets a machine reopen its own storage after a restart with nothing stored.
- *Another instance's volume.* Every instance of one image on one processor, launched the same way with
  the same host data, derives the same key. So a host can give one instance another instance's volume, and
  that instance opens it and acts as the identity it holds. A fix is known and not built: bind a volume to
  its owner through something the host cannot choose and the owner's device checks, so that an instance
  opens only the volume of the identity it was adopted for.
- *A change to an older firmware level on the same chip.* No TCB version is selected, so the guest names
  no level, and the key cannot be relied on to refuse an older one where the reported level allows it.
  The owner's device checks the firmware level against a minimum at adoption and restore (ADR-029), not
  at every boot. A fix is known and not built: select the TCB version and name a level recorded with the
  volume, which the firmware allows at or below its committed level (table 17), and move the record
  forward when the committed level rises. The volume then stays openable across an update. That alone
  does not protect what is already on the disk: moving a key slot forward leaves the volume key
  unchanged, so whoever kept a copy of the old header and can run firmware at the old level still opens
  it. After an update that fixes a flaw, the volume is encrypted again under a new key at the new level,
  which protects what is written from then on, and the identity's keys that were on the disk before are
  rotated by its owners.
- *The processor's manufacturer.* It issues the certificates of the chip key and could derive the chip
  key, and so the volume key. Accepted by design: every key this request may select is rooted in the
  manufacturer's secrets. A later key selector that named a root the manufacturer does not hold would
  change this.
- *An earlier copy of the volume.* The volume is encrypted but has no integrity or freshness protection,
  so whoever holds the disk can return it to an earlier state, or run a copy of it, and the same launch
  opens either. A fix is known and not built: authenticated encryption of the volume for integrity, and a
  state the machine checks against one held outside it for freshness.
- *The owners' recovery record.* Whoever holds the disk can replace the owners' recovery keyslot and its
  record with well-formed ones that open nothing for the owners; the header check accepts them, and the
  owners learn of it only when they need the recovery. The data stays confidential; what is lost is the
  owners' way back in. A fix is known and not built: detect it, by the owner's device opening its own entry
  in the record from time to time, or by anchoring a digest of the record where the host cannot change it,
  such as the identity's key log, and checking the volume's record against it.
- *A service module above the guest.* The software requests its key at the most privileged level, VMPL 0,
  and so does not run beneath a service module placed above it. Accepted by design: such a component would
  change the measurement.
- *Other hardware.* The key is not portable between processors, so moving a machine to other hardware is
  a restore. Accepted by design.
