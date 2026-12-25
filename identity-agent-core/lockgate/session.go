package lockgate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"sync"

	"golang.org/x/crypto/hkdf"

	"identity-agent-core/secureenclave"
)

// State is whether the identity this process serves can be used right now.
type State string

const (
	// StateUngated: the profile has no gate (made before one existed). It is
	// served as it always was, and says so; nothing about it is locked.
	StateUngated State = "ungated"
	// StateLocked: gated, and no key is held. The seed is not read.
	StateLocked State = "locked"
	// StateOpen: gated and logged in; the key is held in memory.
	StateOpen State = "open"
)

// ErrNotLoggedOut is the answer when a lock could not complete because the
// device-held copy of GK could not be deleted. The identity is then still open
// and must be shown as logged in, never as locked.
var ErrNotLoggedOut = errors.New("could not log out: the device-held key could not be deleted, so the identity is still open")

// heldKey is an open profile's entry in the ring. profile is its id; label is
// the name its seals are made under, which for a profile made before it was
// called by its id is another name (a_profile_is_named_by_its_own_id.go).
// openedUnder is the hardware key the copy of the gate key that opened it says
// it is under, nil when that copy was not wrapped.
type heldKey struct {
	profile     string
	label       string
	gk          GK
	openedUnder *string
}

var (
	ringMu sync.RWMutex
	ring   = map[string]heldKey{}
)

// sealer looks the key up at each use and works on a copy, so a lock zeroing
// the held key cannot leave a seal running under an all-zero one.
type sealer struct{ dataDir string }

func (s sealer) key() (string, GK, error) {
	ringMu.RLock()
	defer ringMu.RUnlock()
	h, ok := ring[s.dataDir]
	if !ok {
		return "", nil, secureenclave.ErrIdentityLocked
	}
	return h.label, append(GK(nil), h.gk...), nil
}

func (s sealer) Seal(plain []byte) ([]byte, error) {
	p, k, err := s.key()
	if err != nil {
		return nil, err
	}
	defer k.Zero()
	return Seal(k, p, plain)
}

func (s sealer) Open(sealed []byte) ([]byte, error) {
	p, k, err := s.key()
	if err != nil {
		return nil, err
	}
	defer k.Zero()
	return Open(k, p, sealed)
}

// DeriveKey is HKDF-SHA256 of GK with info as the purpose, n bytes. GK does not
// leave the package: the secureenclave package asks for what it needs from it
// (the TPM authorization value of a desktop's controller key is
// DeriveKey("tpm-auth"), ADR-074 section 3), and works on a copy that is zeroed
// here, as Seal does.
func (s sealer) DeriveKey(info string, n int) ([]byte, error) {
	if info == "" || n <= 0 || n > 64 {
		return nil, errors.New("a derived key needs a purpose and a length of 1 to 64 bytes")
	}
	_, k, err := s.key()
	if err != nil {
		return nil, err
	}
	defer k.Zero()
	if !k.Valid() {
		return nil, fmt.Errorf("a gate key is %d bytes, got %d", KeyLen, len(k))
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(hkdf.New(sha256.New, k, nil, []byte(info)), out); err != nil {
		return nil, err
	}
	return out, nil
}

// lookup is what secureenclave asks, per data directory.
func lookup(dataDir string) (secureenclave.GateSealer, bool) {
	if refusalOf(dataDir) != nil {
		// A directory this core must not serve is locked, whatever is in it.
		return nil, true
	}
	if !(&Profile{dir: dataDir}).Gated() {
		return nil, false
	}
	ringMu.RLock()
	_, ok := ring[dataDir]
	ringMu.RUnlock()
	if !ok {
		return nil, true
	}
	return sealer{dataDir: dataDir}, true
}

// Install makes the seed layer ask this package whether a profile is gated and
// open. Call once at start; returns the function that undoes it.
func Install() (restore func()) {
	r1 := secureenclave.UseGate(lookup)
	r3 := secureenclave.UseProfileLookup(profileOfDataDir)
	r5 := secureenclave.UseOpenedUnderLookup(openedUnderOfDataDir)
	r4 := secureenclave.UseGateFounder(foundAgain)
	r6 := secureenclave.UseGateKeyIsChanging(aChangeIsUnfinished)
	r2 := secureenclave.UseGateRequirement(func(dataDir string) bool {
		requiredMu.RLock()
		defer requiredMu.RUnlock()
		return required[dataDir]
	})
	return func() {
		r6()
		r4()
		r5()
		r3()
		r2()
		r1()
	}
}

// profileOfDataDir names the profile whose gate is open at dataDir, for the
// hardware key that profile has of its own. It answers only from the ring, which
// the core filled in memory from the profile id it was started with. It never
// reads gate.json: that file is plain, and same-user code can edit it to name
// another profile and so point this one at that profile's hardware key.
// "" means no open gate there, so the device-wide key. A locked profile cannot be
// written to (the store is refused), and opening what is already written uses
// the key named in the envelope, so nothing needs a locked profile's name.
func profileOfDataDir(dataDir string) string {
	ringMu.RLock()
	defer ringMu.RUnlock()
	if h, ok := ring[dataDir]; ok {
		return h.profile
	}
	return ""
}

// openedUnderOfDataDir names the hardware key the open profile at dataDir was
// opened under, for a write that cannot go under the profile's own.
func openedUnderOfDataDir(dataDir string) (string, bool) {
	ringMu.RLock()
	defer ringMu.RUnlock()
	if h, ok := ring[dataDir]; ok && h.openedUnder != nil {
		return *h.openedUnder, true
	}
	return "", false
}

var (
	requiredMu sync.RWMutex
	required   = map[string]bool{}
)

// Require says that the profile at dataDir must have a gate before any seed is
// stored in it (a build with gates, a profile made now). If making the gate
// failed, the store is refused and the next start tries again.
func Require(dataDir string) {
	requiredMu.Lock()
	required[dataDir] = true
	requiredMu.Unlock()
}

// RequireFounding is Require, and also says how to make the gate: the session
// whose Found failed. A store that finds the gate still missing calls it once
// before refusing, so a gate that could not be made at start (the app had not
// yet registered its keystore host) is made when the seed is stored, and the
// order the app did things in does not matter.
func RequireFounding(dataDir string, s *Session) {
	Require(dataDir)
	foundersMu.Lock()
	founders[dataDir] = s
	foundersMu.Unlock()
}

var (
	foundersMu sync.Mutex
	founders   = map[string]*Session{}
)

// foundAgain retries the founding for dataDir. Serialised, and a gate made in
// the meantime is a success.
func foundAgain(dataDir string) error {
	foundersMu.Lock()
	defer foundersMu.Unlock()
	s := founders[dataDir]
	if s == nil {
		return secureenclave.ErrGateRequired
	}
	if s.P.Gated() {
		return nil
	}
	return s.Found()
}

// hold puts an open profile in the ring: p's id, the label its seals are made
// under, the key, and the hardware key it was opened under.
func hold(p *Profile, label string, gk GK) {
	ringMu.Lock()
	if old, ok := ring[p.dir]; ok && &old.gk[0] != &gk[0] {
		old.gk.Zero()
	}
	ring[p.dir] = heldKey{profile: p.id, label: label, gk: gk, openedUnder: p.keyOpenedUnder()}
	ringMu.Unlock()
}

func drop(dataDir string) {
	ringMu.Lock()
	if old, ok := ring[dataDir]; ok {
		old.gk.Zero()
		delete(ring, dataDir)
	}
	ringMu.Unlock()
}

// Session is one identity's gate in a running core: its state, and the moves
// between locked and open.
type Session struct {
	P *Profile
	G *Gate
	// refusal is set for a data directory this core must not serve
	// (NewRefusingSession): the state is locked and every move is refused.
	refusal error
}

// NewSession ties a profile to its gate.
func NewSession(p *Profile, g *Gate) *Session {
	g.Profile = p
	serve(p.dir)
	return &Session{P: p, G: g}
}

// State is derived from what is on disk and in memory, never from a flag that
// could disagree with them.
func (s *Session) State() State {
	if s.refusal != nil {
		return StateLocked
	}
	if !s.P.Gated() {
		return StateUngated
	}
	ringMu.RLock()
	_, ok := ring[s.P.dir]
	ringMu.RUnlock()
	if ok {
		return StateOpen
	}
	return StateLocked
}

// Reopen is what a core does at start. A logged-in profile (device-held copy
// present) opens by reading it, with nobody present: the phone killed by its
// operating system. A logged-out one stays locked.
func (s *Session) Reopen() error {
	// A core stopped and started again in one process finds what the earlier
	// run left in memory. None of it is trusted: the key is dropped, and the
	// profile is opened again from what is on disk or stays locked.
	defer secureenclave.KeepTheGateKey(s.P.dir)()
	drop(s.P.dir)
	s.P.forget()
	if err := s.refused(); err != nil {
		return err
	}
	if !s.P.Gated() {
		return nil
	}
	// A record written before the profile was called by its id gets the id.
	if err := s.P.bindTheRecord(); err != nil {
		log.Printf("[lockgate] the gate record could not be written with this profile's id; it is read as it is: %v", err)
	}
	// A secret change a crash cut short is finished before anything is read, so
	// the device-held key and the seed agree.
	if err := s.P.FinishPendingChange(); err != nil {
		return fmt.Errorf("a change of the identity secret was cut short and could not be finished: %w", err)
	}
	// What the profile holds moves under its own hardware key. It needs the
	// hardware only, so a logged-out profile moves too, and stays locked.
	s.P.moveToTheProfilesOwnKey()
	gk, heldAs, err := s.P.readDeviceHeldAs()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		// Present and unreadable: the hardware key is gone or changed. Locked,
		// and the person is told why; the phrase restores.
		return fmt.Errorf("the device-held key is there and cannot be opened: %w", err)
	}
	label, err := s.P.theLabelThatOpens(gk, heldAs)
	if err != nil {
		gk.Zero()
		return err
	}
	hold(s.P, label, gk)
	return nil
}

// Found makes the gate for a profile being made and opens it: the new profile
// is logged in.
func (s *Session) Found() error {
	if err := s.refused(); err != nil {
		return err
	}
	gk, err := s.P.Create()
	if err != nil {
		return err
	}
	hold(s.P, s.P.id, gk)
	return nil
}

// Unlock opens a locked profile from a log-in result. secret is the optional
// identity secret, "" when the owner set none.
func (s *Session) Unlock(r ProviderResult, secret string) error {
	defer secureenclave.KeepTheGateKey(s.P.dir)()
	if err := s.refused(); err != nil {
		return err
	}
	if s.State() == StateUngated {
		return ErrNoGate
	}
	gk, err := s.G.Release(r, secret)
	if err != nil {
		return err
	}
	if s.State() == StateOpen {
		// Already open: the result was valid, and nothing changes.
		gk.Zero()
		return nil
	}
	// Release read the record, so the label is the record's.
	label, err := s.P.labelToSealUnder()
	if err != nil {
		gk.Zero()
		return err
	}
	if err := s.P.WriteDeviceHeld(gk); err != nil {
		gk.Zero()
		return fmt.Errorf("could not write the device-held key, so the identity stays locked: %w", err)
	}
	hold(s.P, label, gk)
	return nil
}

// Lock logs the identity out: deletes the device-held copy (and proves it gone),
// then zeroes and drops the key. If the deletion fails the identity stays open
// and ErrNotLoggedOut is returned. The caller has already stopped the identity
// answering and drained what was in progress (section 5).
func (s *Session) Lock() error {
	defer secureenclave.KeepTheGateKey(s.P.dir)()
	// A profile this run opened is not refused its log-out because of what its
	// record says now: a record changed under a running core must not by itself
	// keep the identity open. Only a directory that is not open is refused.
	// (An unfinished change of the secret that cannot be finished with the
	// record as it now is still stops the log-out, below.)
	if s.State() != StateOpen {
		if err := s.refused(); err != nil {
			return err
		}
	}
	if s.State() == StateUngated {
		return ErrNoGate
	}
	// A change a crash cut short holds the new key under the device's wrapper
	// alone, until it is finished. Finished before the log-out, so a logged-out
	// identity leaves nothing behind that opens it without the provider. If it
	// cannot be finished the identity is reported as still open.
	if err := s.P.FinishPendingChange(); err != nil {
		return fmt.Errorf("%w: a change of the identity secret could not be finished first: %v", ErrNotLoggedOut, err)
	}
	if err := s.P.DeleteDeviceHeld(); err != nil {
		return fmt.Errorf("%w: %v", ErrNotLoggedOut, err)
	}
	drop(s.P.dir)
	return nil
}

// Key is the key sealing the profile while it is open, for re-sealing. The copy
// returned is the caller's to zero.
func (s *Session) Key() (GK, error) {
	ringMu.RLock()
	h, ok := ring[s.P.dir]
	ringMu.RUnlock()
	if !ok {
		return nil, secureenclave.ErrIdentityLocked
	}
	return append(GK(nil), h.gk...), nil
}

// ChangeSecret sets (secret != "") or removes (secret == "") the optional
// identity secret, re-sealing the stored seed first. current is the secret now
// in force, "" if none, and must be right: it is checked through the gate's own
// counter, so this is no way round the delay.
func (s *Session) ChangeSecret(current, secret string) error {
	// Until the new key is the one in memory, nothing is sealed under the old.
	defer secureenclave.KeepTheGateKey(s.P.dir)()
	if err := s.refused(); err != nil {
		return err
	}
	if s.State() != StateOpen {
		return secureenclave.ErrIdentityLocked
	}
	if err := s.P.FinishPendingChange(); err != nil {
		return err
	}
	base, err := s.P.readGateCopy()
	if err != nil {
		return err
	}
	defer base.Zero()
	have, err := s.P.effective(base, current, s.G.now())
	if err != nil {
		return err
	}
	if &have[0] != &base[0] {
		defer have.Zero()
	}
	var cerr error
	if secret == "" {
		cerr = s.P.RemoveSecret(have)
	} else {
		cerr = s.P.SetSecret(have, secret)
	}
	if cerr != nil {
		return cerr
	}
	// The held key is now the new effective key.
	if gk, heldAs, err := s.P.readDeviceHeldAs(); err == nil {
		hold(s.P, heldAs, gk)
	}
	return nil
}
