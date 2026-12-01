package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"

	"identity-agent-core/backup"
	"identity-agent-core/buildmode"
	"identity-agent-core/relay"
	"identity-agent-core/secureenclave"

	"identity-agent-core/internal/jsonreply"
)

// rootKeyMayLiveHere decides whether a root key may be stored on this machine,
// given the hardware's own answer and whether this is a development build.
//
// A production build (the default) permits a root key only on proven-usable
// hardware — the long note at the call site says why unknown and
// present-but-unusable do not qualify. A development build also permits it on a
// machine with no usable key store, because the machines developer mode runs on
// are exactly those, and a development-realm root that lives in a file is the
// accepted property of that mode.
//
// The build realm is a compile-time constant rooted in a separate trust anchor,
// so this is not the runtime escape hatch that was removed from this route: a
// production binary cannot be told to stop checking, and the identity this
// admits is a development-realm one that must never be relied on in production.
func rootKeyMayLiveHere(permitted, dev bool) bool {
	return permitted || dev
}

// One root of trust: the onboarding mnemonic. The client layer (which generates
// and holds the mnemonic) hands its standard BIP39 seed to the local core here,
// once, at identity creation or recovery. Every HD-derived key — pairwise
// contacts, login relationships, asset signing, audit signing, the
// credential-vault key — then derives from the same root the identity itself
// does, so the seed phrase alone recovers everything. The core never sees the
// mnemonic words, only the derived 64-byte seed; the seed is never returned by
// any endpoint.

type rootSeedRequest struct {
	SeedB64 string `json:"seed_b64"`
}

// detectKeyProtection is the gate's view of this machine, behind a seam so the
// refusal can be tested on any host.
//
// It used to call secureenclave.DetectCapability directly, and the test for the
// refusal relied on the HOST being unable to answer — which was true on every
// platform when this was written and is true on none of them now. A test whose
// precondition is our own missing code stops testing anything the day that code
// is written, and it stopped silently: the install simply succeeded and the
// assertion about refusing never ran.
var detectKeyProtection = secureenclave.DetectCapability

// refuseWhenThisComputerAnswersToSomebody answers 409 and returns true when this
// computer holds its own key and names somebody else as its owner. What is
// refused ([what]) would put the owner's root, or the phrase that recreates it,
// on a machine they do not carry. Shared by every route that files such a
// thing, so they cannot drift apart.
func (s *CoreServer) refuseWhenThisComputerAnswersToSomebody(w http.ResponseWriter, what string) bool {
	owner, oerr := s.ownerAuthority()
	if oerr != nil || owner == nil {
		return false
	}
	self := ""
	if identity, ierr := s.DataStore.GetIdentity(); ierr == nil && identity != nil {
		self = identity.AID
	}
	if owner.AID == "" || owner.AID == self {
		return false
	}
	writeError(w, http.StatusConflict, "This computer answers to somebody",
		"it holds its own key and names "+owner.AID+" as its owner, so "+what+
			" has no business here — that key belongs on the device its owner carries, "+
			"and a copy of it on this machine could never be taken back")
	return true
}

// handleSetRootSeed installs the mnemonic-derived root seed. Local owner only.
// Idempotent for the same seed; a DIFFERENT established seed is refused — the
// HD root of an identity must never silently rotate.
func (s *CoreServer) handleSetRootSeed(w http.ResponseWriter, r *http.Request) {
	// A MACHINE THAT ANSWERS TO SOMEBODY ELSE TAKES NO ROOT SEED. Ever.
	//
	// This is the hole the pairing work left open. A paired computer holds its
	// own key and names its owner in the event that founded it — the owner's
	// root belongs on the owner's own device and nowhere else. Installing it
	// here would put the identifier that identifies a person in every
	// relationship they have onto a machine they do not carry, and from which
	// it can be copied; and it would do so silently, because everything would
	// keep working.
	//
	// Refused rather than gated. The old protection was that the client checked
	// it was talking to a loopback address before handing anything over, which
	// is a convention in the caller and not a control: anything able to sign as
	// the owner could install a seed from anywhere. Asking the question here,
	// about this machine's own state, cannot be bypassed by not asking.
	//
	// It does not stop the case this endpoint exists for. A computer that IS
	// the identity — no phone, keys on this machine — answers to nobody else,
	// so it is unaffected. That is the whole distinction: whose root this is.
	if s.refuseWhenThisComputerAnswersToSomebody(w, "a root seed") {
		return
	}

	// A root seed only goes onto a machine that can protect it.
	//
	// This used to be enforced in the client, which checked that it was talking
	// to a loopback address before handing anything over. That is a convention,
	// not a control: the check lives in the caller, so anything able to sign as
	// the owner could install a seed from anywhere and the agent would accept
	// it. The rule belongs here, where it cannot be bypassed by not asking.
	//
	// Loopback is also the wrong rule. A root key may legitimately live on a
	// rented machine — that is the whole point of sealed infrastructure, and it
	// is the answer for somebody whose only device cannot protect a key. What
	// makes it safe is not where the machine is but whether it can hold a key
	// that cannot be copied off it.
	//
	// So the question asked is the one that matters: can this hardware protect
	// a key? A machine that cannot is refused, because a seed written there is
	// a file, and whoever copies that file becomes its owner permanently, with
	// nothing to detect and no rotation possible.
	//
	// Anything but a PROVEN usable answer refuses. Including unknown.
	//
	// Unknown used to pass with a warning, on the reasoning that refusing over
	// a non-measurement turns "we did not look" into "you may not use this
	// software". That reasoning is wrong here, and the reason it is wrong is
	// the reason unknown is usually returned: not that the machine could not
	// answer, but that the detector for this platform has not been written.
	// That is our gap, and shipping onto a platform we have not taught this
	// software to inspect is a decision to not know.
	//
	// The consequence of being wrong is total and permanent. A seed on a
	// machine that cannot protect it is a file, and whoever copies that file
	// becomes the identity, undetectably, with no rotation possible. There is
	// no partial version of that failure to trade against the inconvenience of
	// refusing.
	//
	// So a platform without a detector cannot hold a root key, and the way to
	// change that is to write the detector rather than to widen the gate.
	// Superseded 2026-08-19: unknown does NOT proceed.
	//
	// ASKED AS RootKeyPermitted, NOT AS A LIST OF STATUSES TO REFUSE. capability.go
	// ships that method and enclave_detect.go says why: it is "the question
	// everything downstream actually asks, so it is answered here rather than
	// left to each caller to re-derive from the status and get subtly wrong."
	// A list of bad statuses fails open — a fifth status added later, or a
	// zero-value Capability whose Status is "", matches none of them and
	// installs the seed. Asking for the one good answer cannot do that.
	cap := detectKeyProtection()
	if !rootKeyMayLiveHere(cap.RootKeyPermitted(), buildmode.IsDev()) {
		// No way past THIS ROUTE in a production build, and that is the change.
		//
		// There used to be one: IA_ALLOW_UNPROTECTED_ROOT_KEY, so that work
		// could continue on a platform whose detector had never been written.
		// That reason has expired — every supported platform answers now — so
		// what remained was a named, documented way to write a root seed onto a
		// machine that cannot protect it. The consequence of using it is total
		// and permanent: the seed is a file, whoever copies that file becomes
		// the identity, and no rotation undoes it. An escape hatch nobody needs
		// is one somebody will use.
		//
		// The development-build relaxation (rootKeyMayLiveHere) is not a
		// reopening of that hatch. That one was a runtime variable, settable on
		// any build including the one people rely on; the realm is a
		// compile-time constant rooted in a separate trust anchor, absent from a
		// production binary, and admits only a development-realm identity. A
		// production build still refuses here.
		//
		// THE SAME RULE NOW HOLDS WHEREVER A PERSON'S ROOT SEED IS WRITTEN.
		// secureenclave.StoreIdentityRootSeed asks it itself, and recovery asks
		// it before restoring anything, so recovering onto a machine this route
		// refuses is refused too. The device-local seeds (EnsureRootSeed, used
		// by login and asset signing) are not anybody's identity and go through
		// StoreDeviceLocalSeed.
		//
		// The way to run a PRODUCTION build on hardware this route refuses is to
		// fix the hardware, or to hold the identity somewhere else and control
		// it from here. It is not to tell the Identity Agent to stop checking.
		writeRootSeedRefused(w, refusalFor(cap))
		return
	}
	if !s.isOwner(r) {
		jsonError(w, "keystore management is for the owner of this agent", http.StatusForbidden)
		return
	}
	var req rootSeedRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SeedB64 == "" {
		jsonError(w, "body must be {\"seed_b64\": \"<base64 BIP39 seed>\"}", http.StatusBadRequest)
		return
	}
	seed, err := base64.StdEncoding.DecodeString(req.SeedB64)
	if err != nil {
		jsonError(w, "seed_b64 is not valid base64", http.StatusBadRequest)
		return
	}
	if len(seed) < 32 || len(seed) > 64 {
		jsonError(w, "seed must be 32-64 bytes (the standard BIP39 seed is 64)", http.StatusBadRequest)
		return
	}

	// A SEED THIS MACHINE MADE FOR ITSELF GIVES WAY TO A PERSON'S, WHILE
	// NOTHING DEPENDS ON IT.
	//
	// An Identity Agent started with a relay named has made a seed of its own
	// before anybody could hand it one (loadRelayEnrolment). Refusing the
	// person's seed for that left a device whose identity came from the
	// recovery words and whose root seed did not: its backups opened only on
	// that device. So that seed is replaced, where this machine has no
	// identity, no owner, no founding or restore under way, and nothing made
	// from the seed but its relay enrolments
	// (nothingOutsideHoldsThisMachinesSeed), which are given up and made
	// again. Every other seed already here is refused as before: a person's
	// own, and a machine's own once anything depends on it.
	//
	// No pairwise identifier is minted from a seed being given up (seedInUse).
	// Where one may be given up, no founding begins and no backup is collected
	// meanwhile either (the founding locks). Those are taken only then: a
	// founded Identity Agent's backup holds one of them for as long as it
	// runs, and the same seed handed to it again must not wait for that.
	outcome, gaveUp, err := s.giveAPersonsSeed(seed, false)
	if errors.Is(err, errAskedWithoutTheFoundingLocks) {
		outcome, gaveUp, err = s.giveAPersonsSeed(seed, true)
	}
	if gaveUp.replaced {
		// Whatever the answer below: the seed changed, so the relay session
		// on the old enrolment ends and this Identity Agent enrols again.
		log.Printf("[keystore] the seed this machine made for itself, which nothing depended on, " +
			"has given way to its owner's: this Identity Agent's root seed is now the one their " +
			"recovery words produce")
		s.giveUpTheRelayOf(gaveUp.relay)
	}

	switch {
	case err == nil:
	case errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished):
		log.Printf("[identity-agent-core] refusing to set a root seed: %v", err)
		jsonError(w, "a different root seed is already established on this agent — recover with the original seed phrase, or reset the agent's data directory to start over", http.StatusConflict)
		return
	case secureenclave.IsRootSeedRefusal(err):
		// This machine cannot protect the seed, or a seed is stored and this
		// build refuses to use it (unwrapped, in production). Not replaced
		// either: the answer is the refusal.
		writeRootSeedRefused(w, err.Error())
		return
	case errors.Is(err, secureenclave.ErrStoredSeedUnreadable):
		// A seed is stored and could not be read (a brief unwrap failure, a
		// damaged file). Only "there is none" may be answered by writing one:
		// anything else would replace the only copy with a different phrase.
		log.Printf("[identity-agent-core] refusing to set a root seed: the stored one could not be read: %v", err)
		jsonError(w, "a root seed is stored on this agent and could not be read just now, so it was not replaced — try again, or restore from a backup", http.StatusServiceUnavailable)
		return
	default:
		log.Printf("[identity-agent-core] the root seed was not stored: %v", err)
		jsonError(w, "failed to store root seed", http.StatusInternalServerError)
		return
	}

	if outcome != secureenclave.PersonsSeedUnchanged && !cap.RootKeyPermitted() && buildmode.IsDev() {
		// Permitted only by the development-build relaxation, and a store has
		// actually happened. Loud on purpose: the seed is stored UNWRAPPED on a
		// machine with no usable key store — exactly what a production build
		// refuses — so this identity must never be relied on as a production one.
		log.Printf("[identity-agent-core] *** DEVELOPMENT BUILD *** stored a root key on a machine with no usable hardware key store (%s) — allowed only because this is a development build; the seed is stored UNWRAPPED and this identity must never be relied on as a production identity", cap.String())
	}
	switch outcome {
	case secureenclave.PersonsSeedUnchanged:
		jsonResponse(w, map[string]any{"status": "unchanged"})
	default:
		jsonreply.Write(w, http.StatusCreated, map[string]any{"status": "stored"})
	}
}

// errAskedWithoutTheFoundingLocks is giveAPersonsSeed finding, without the
// founding locks, a seed this machine made for itself: whether anything
// depends on it is answered only with them held.
var errAskedWithoutTheFoundingLocks = errors.New("whether this machine's own seed may be replaced is asked with the founding locks held")

// giveAPersonsSeed stores seed as this Identity Agent's root seed
// (secureenclave.GiveAPersonsRootSeed). With foundingLocks it may replace a
// seed this machine made for itself, where nothing depends on that one;
// without them it answers errAskedWithoutTheFoundingLocks instead of deciding.
func (s *CoreServer) giveAPersonsSeed(seed []byte, foundingLocks bool) (outcome string, gaveUp whatWasGivenUp, err error) {
	mayReplace := func() error { return errAskedWithoutTheFoundingLocks }
	if foundingLocks {
		backup.FoundingGate.Lock()
		defer backup.FoundingGate.Unlock()
		foundingMu.Lock()
		defer foundingMu.Unlock()
		mayReplace = s.nothingOutsideHoldsThisMachinesSeed
	}
	s.seedInUse.Lock()
	defer s.seedInUse.Unlock()
	outcome, err = secureenclave.GiveAPersonsRootSeed(s.DataDir, seed, mayReplace, func() {
		gaveUp = whatWasGivenUp{replaced: true, relay: s.dropWhatTheOldSeedMade()}
	})
	return outcome, gaveUp, err
}

// whatWasGivenUp is whether a seed this machine made for itself was replaced,
// and the relay manager that ran on its enrolment, if one did.
type whatWasGivenUp struct {
	replaced bool
	relay    *relay.Manager
}

// handleRootSeedStatus reports whether a root seed is established (never the
// seed itself). The owner and its controllers only. Lets the client decide whether a handoff is
// still needed.
//
// A STORED SEED THIS BUILD REFUSES TO USE IS STILL A SEED. Answering
// established:false for it told a client "no seed here", which invites a
// handoff that would replace the only copy. It is reported as established and
// refused, with the root-seed refusal code and reason, so a client can tell
// "nothing here" from "something here that may not be used".
func (s *CoreServer) handleRootSeedStatus(w http.ResponseWriter, r *http.Request) {
	if !s.isOwnerOrItsController(r) {
		jsonError(w, "keystore management is for the owner of this agent", http.StatusForbidden)
		return
	}
	_, err := secureenclave.LoadRootSeed(s.DataDir)
	if secureenclave.IsRootSeedRefusal(err) {
		jsonResponse(w, map[string]any{"established": true, "refused": true,
			"code": rootSeedRefusedCode, "details": err.Error()})
		return
	}
	jsonResponse(w, map[string]any{"established": err == nil})
}
