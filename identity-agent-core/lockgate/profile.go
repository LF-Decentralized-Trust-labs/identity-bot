package lockgate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/buildmode"
	"identity-agent-core/secureenclave"
)

// Files, all in <data dir>/gate/. Only the two .key files hold GK, and both are
// held under the platform's hardware key where there is one. gate.json holds the
// optional secret's salt and check value: whoever has GK could use them to
// test guesses offline.
const (
	gateDirName      = "gate"
	recordFile       = "gate.json"
	gateCopyFile     = "gate-copy.key"
	deviceHeldFile   = "device-held.key"
	attemptsFile     = "attempts.json"
	useGateCopy      = "gate-copy"
	useDeviceHeld    = "device-held"
	currentRecordVer = 2
)

// record is gate.json: what a reader may know without any key.
//
// Profile is the profile's LABEL: the name its seals and the holders of its
// gate key's copies were made under, fixed for the life of the profile. ID is
// the profile this gate belongs to. For a profile made now the two are equal.
// A record written before version 2 has no ID, and its Profile is the name the
// profile was called then (see a_profile_is_named_by_its_own_id.go); it is kept
// in Profile, where an earlier build reads it, and the ID is added.
type record struct {
	V       int       `json:"v"`
	Profile string    `json:"profile"`
	ID      string    `json:"id,omitempty"`
	Created time.Time `json:"created"`
	// Secret is present when the owner set the optional identity secret
	// (ADR-074 section 4). It holds the salt and a check value, never the secret.
	Secret *secretRecord `json:"secret,omitempty"`
}

// ErrNoGate is the answer when a profile has no gate: it was made before this
// existed, or has not been made yet.
var ErrNoGate = errors.New("this profile has no gate")

// ErrAlreadyGated is Create's answer for a profile that has one. A gate is made
// once, when the profile is: a second GK would orphan everything sealed under
// the first.
var ErrAlreadyGated = errors.New("this profile already has a gate")

// ErrHardwareLayerMissing is the refusal to rest a GK where the platform has
// nothing to wrap it with. A production build stores neither copy unwrapped, for
// the reason it stores no root seed unwrapped (ADR-028).
var ErrHardwareLayerMissing = errors.New("this machine has no working hardware key to rest the gate key under, so the gate key would sit in a plain file")

// attemptMu serialises counting wrong secrets, so parallel tries cannot be
// counted as one.
var attemptMu sync.Mutex

// Profile is one identity's gate on this device.
type Profile struct {
	dir string
	id  string
	// earlier holds the names this profile may have been called before it was
	// called by its id (a_profile_is_named_by_its_own_id.go).
	earlier []string
	mu      sync.Mutex

	// What this run has learnt, under names: the label when no record says it,
	// and the hardware key the copy of the gate key that opened the profile
	// says it is under.
	names       sync.Mutex
	shownLabel  string
	openedUnder *string
}

// OpenProfile names the gate of the profile whose data directory is dataDir.
// Nothing is read or written until it is used.
func OpenProfile(dataDir, profileID string) *Profile {
	return OpenProfileOnceCalled(dataDir, profileID)
}

// namedProfiles remembers which profile each data directory belongs to, so the
// seed layer (which knows only a directory) can still ask the hardware about the
// profile's own key while the profile is locked, when nothing else names it.
var namedProfiles sync.Map

// profileID is this profile's id, from what it was opened with or, for the
// directory-only Profile the seed layer makes, from when it was last opened.
func (p *Profile) profileID() string {
	if p.id != "" {
		return p.id
	}
	if v, ok := namedProfiles.Load(p.dir); ok {
		return v.(string)
	}
	return ""
}

// ID is the profile's identifier.
func (p *Profile) ID() string { return p.id }

// DataDir is the profile's data directory.
func (p *Profile) DataDir() string { return p.dir }

func (p *Profile) path(name string) string { return filepath.Join(p.dir, gateDirName, name) }

// Gated reports whether this profile has a gate.
func (p *Profile) Gated() bool {
	_, err := os.Stat(p.path(recordFile))
	// Only "there is no record" means no gate. A stat that fails any other way
	// (permissions, I/O) is not evidence the profile is ungated, and an
	// identity must not fall open on it.
	if err == nil || !os.IsNotExist(err) {
		return true
	}
	// No record, but a seed sealed under a gate layer, or a controller key made
	// under one (a desktop holds no seed, and its key is what says it was gated):
	// the gate was deleted or lost. That is locked or broken, never ungated, and
	// never founded again over the key.
	return p.theGateIsEvidencedElsewhere()
}

// theGateIsEvidencedElsewhere is true when something other than the record shows
// the profile was gated.
func (p *Profile) theGateIsEvidencedElsewhere() bool {
	return secureenclave.TheStoredSeedIsUnderAGate(p.dir) ||
		secureenclave.TheControllerKeyIsUnderAGate(p.dir, p.profileID())
}

// RecordIsMissing says the profile is gated by its seed or its controller key but
// its gate record is not there (deleted, or never finished).
func (p *Profile) RecordIsMissing() bool {
	_, err := os.Stat(p.path(recordFile))
	return os.IsNotExist(err) && p.theGateIsEvidencedElsewhere()
}

// HardwareHeld reports whether the gate copy was written under the platform's
// hardware key, from what its own envelope says. It asks the platform nothing,
// so a screen can poll it.
func (p *Profile) HardwareHeld() bool {
	b, err := os.ReadFile(p.path(gateCopyFile))
	return err == nil && secureenclave.HeldKeyIsWrapped(b)
}

// LoggedIn reports whether the device-held copy exists: the one state of a gated
// profile from which a restart reopens with nobody present.
func (p *Profile) LoggedIn() bool {
	_, err := os.Stat(p.path(deviceHeldFile))
	return err == nil
}

func (p *Profile) readRecord() (*record, error) {
	b, err := os.ReadFile(p.path(recordFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrNoGate
		}
		return nil, err
	}
	var r record
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("the gate record is unreadable: %w", err)
	}
	if r.Profile == "" {
		// A record that names nothing is a damaged record, not somebody else's.
		return nil, errors.New("the gate record is unreadable: it names no profile")
	}
	if !p.theRecordIsThisProfiles(&r) {
		return nil, fmt.Errorf("%w: it is for profile %q, not %q", ErrRecordIsAnothers, r.boundTo(), p.id)
	}
	// In memory a record is always in today's form, so whoever writes it back
	// (a change of the identity secret) writes that.
	r.V, r.ID = currentRecordVer, p.id
	return &r, nil
}

func (p *Profile) writeRecord(r *record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return atomicfile.Write(p.path(recordFile), b, 0o600)
}

func (p *Profile) mustHaveHardwareLayer() error {
	if buildmode.IsDev() || secureenclave.TheWrapperWorksHere(p.dir) {
		return nil
	}
	return ErrHardwareLayerMissing
}

// Create makes the gate: mints GK, writes the gate copy and the device-held copy
// (a new profile is logged in), and the record. It returns GK for the caller to
// seal the profile's secret under, and the caller owns zeroing it.
//
// A profile with a record always has both copies; a partial run leaves files
// and no record, and is redone.
func (p *Profile) Create() (GK, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.Gated() {
		return nil, ErrAlreadyGated
	}
	if err := p.mustHaveHardwareLayer(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(p.dir, gateDirName), 0o700); err != nil {
		return nil, err
	}
	// A profile made now is sealed under its own id, and has no key it was
	// opened under before.
	p.forget()
	p.learnLabel(p.id)
	gk, err := NewGK()
	if err != nil {
		return nil, err
	}
	// The record is written last and Gated() keys on it, so a crash part way
	// leaves files and no gate, and the next Create overwrites them.
	if err := p.writeHeld(gateCopyFile, useGateCopy, gk); err != nil {
		gk.Zero()
		return nil, err
	}
	if err := p.writeHeld(deviceHeldFile, useDeviceHeld, gk); err != nil {
		gk.Zero()
		return nil, err
	}
	if err := p.writeRecord(&record{V: currentRecordVer, Profile: p.id, ID: p.id, Created: time.Now().UTC()}); err != nil {
		gk.Zero()
		return nil, err
	}
	return gk, nil
}

// writeHeld writes a copy of the gate key, held under the profile's own hardware
// key, or, when that key cannot be used, under the key this copy was under or
// the profile was opened under (secondKeyFor).
//
// A PRODUCTION BUILD NEVER WRITES A COPY OF THE GATE KEY UNWRAPPED, and never
// under a hardware key other than those two. The bytes about to be written are
// read for what they say, and the write is refused if they say otherwise.
func (p *Profile) writeHeld(file, use string, gk GK) error {
	if err := p.mustHaveHardwareLayer(); err != nil {
		return err
	}
	label, err := p.labelToSealUnder()
	if err != nil {
		return err
	}
	second := p.secondKeyFor(file)
	held, err := p.heldUnderTheProfilesKey(use+":"+label, gk, second)
	if err != nil {
		return err
	}
	return atomicfile.Write(p.path(file), held, 0o600)
}

// heldUnderTheProfilesKey is gk as it is to be stored for holder, and the check
// writeHeld describes.
func (p *Profile) heldUnderTheProfilesKey(holder string, gk GK, second *string) ([]byte, error) {
	mustWrap := !buildmode.IsDev()
	held, err := secureenclave.KeyToHoldUnderTheProfilesKey(p.dir, p.id, second, holder, gk, mustWrap)
	if err != nil {
		if errors.Is(err, secureenclave.ErrWouldBeHeldUnwrapped) {
			return nil, fmt.Errorf("%w: %v", ErrHardwareLayerMissing, err)
		}
		return nil, err
	}
	if !mustWrap {
		return held, nil
	}
	name, wrapped := secureenclave.HeldKeysWrapKey(held)
	if !wrapped {
		return nil, ErrHardwareLayerMissing
	}
	if name != secureenclave.TheProfilesOwnKeyName(p.dir, p.id) && (second == nil || name != *second) {
		return nil, fmt.Errorf("the gate key would be held under the hardware key %q, which is not this profile's, so it was not written", name)
	}
	return held, nil
}

// secondKeyFor is the hardware key a copy of the gate key goes under when the
// profile's own cannot be used: the one the copy in file is under now, when
// there is one there, and otherwise the one the profile was opened under in
// this run. Nil when there is neither, as for a profile being made.
func (p *Profile) secondKeyFor(file string) *string {
	if file != "" {
		if b, err := os.ReadFile(p.path(file)); err == nil {
			if name, wrapped := secureenclave.HeldKeysWrapKey(b); wrapped {
				return &name
			}
		}
	}
	return p.keyOpenedUnder()
}

func (p *Profile) readHeld(file, use string) (GK, error) {
	k, _, err := p.readHeldAs(file, use)
	return k, err
}

// readHeldAs opens a copy of the gate key and says which label its holder was
// written under. With a record that is the record's label; with none, each name
// the profile may have been sealed under is tried against the holder, which is a
// plain field of the envelope, before the hardware is asked for anything.
func (p *Profile) readHeldAs(file, use string) (GK, string, error) {
	b, err := os.ReadFile(p.path(file))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "", os.ErrNotExist
		}
		return nil, "", err
	}
	k, label, err := p.openHeldAs(use, b)
	if err != nil {
		return nil, "", err
	}
	if !GK(k).Valid() {
		return nil, "", fmt.Errorf("the stored gate key is %d bytes", len(k))
	}
	return k, label, nil
}

func (p *Profile) openHeldAs(use string, held []byte) ([]byte, string, error) {
	var err error
	for _, label := range p.labelsToTry() {
		var k []byte
		k, _, err = secureenclave.OpenKeyHeldUnderTheWrapper(use+":"+label, held)
		if err == nil {
			if name, wrapped := secureenclave.HeldKeysWrapKey(held); wrapped {
				p.learnOpenedUnder(name)
			}
			return k, label, nil
		}
		if !errors.Is(err, secureenclave.ErrHeldForSomethingElse) {
			return nil, "", err
		}
	}
	if err == nil {
		err = secureenclave.ErrHeldForSomethingElse
	}
	return nil, "", err
}

// ReadDeviceHeld returns the key a logged-in profile reopens with after a
// restart. os.ErrNotExist when the profile is logged out.
func (p *Profile) ReadDeviceHeld() (GK, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readHeld(deviceHeldFile, useDeviceHeld)
}

func (p *Profile) readDeviceHeldAs() (GK, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.readHeldAs(deviceHeldFile, useDeviceHeld)
}

// WriteDeviceHeld makes the device-held copy: called at log-in, after the gate
// has released the key.
func (p *Profile) WriteDeviceHeld(gk GK) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.Gated() {
		return ErrNoGate
	}
	return p.writeHeld(deviceHeldFile, useDeviceHeld, gk)
}

// DeleteDeviceHeld removes the device-held copy and PROVES it is gone. A log-out
// whose deletion failed is not a log-out: the caller must report it as not
// logged out, never as locked, so a remove error and a file still present are
// both errors here.
func (p *Profile) DeleteDeviceHeld() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	path := p.path(deviceHeldFile)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("delete the device-held gate key: %w", err)
	}
	if _, err := os.Stat(path); err == nil {
		return errors.New("the device-held gate key is still there after it was deleted")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("could not confirm the device-held gate key is gone: %w", err)
	}
	return p.sweepStrayCopies()
}

// sweepStrayCopies removes the temporary files a write cut short by a crash
// leaves in gate/. Those hold a copy of GK under the wrapper, and a log-out that
// leaves one behind has not removed the key. Only temp files of the two key
// files are touched, and one that cannot be removed is an error: that log-out
// is not complete.
func (p *Profile) sweepStrayCopies() error {
	dir := filepath.Join(p.dir, gateDirName)
	for _, base := range []string{deviceHeldFile, gateCopyFile} {
		stray, err := filepath.Glob(filepath.Join(dir, base+".tmp-*"))
		if err != nil {
			return err
		}
		for _, f := range stray {
			// The gate copy is the one the owner's next log-in needs, and a temp
			// copy of it is only ever a half-written replacement.
			if err := os.Remove(f); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove a stray copy of the gate key: %w", err)
			}
		}
	}
	return nil
}

// readGateCopy is read by Gate.Release only.
func (p *Profile) readGateCopy() (GK, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.Gated() {
		return nil, ErrNoGate
	}
	return p.readHeld(gateCopyFile, useGateCopy)
}
