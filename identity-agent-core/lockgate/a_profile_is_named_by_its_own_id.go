package lockgate

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"slices"
	"sync"

	"identity-agent-core/secureenclave"
)

// A PROFILE IS NAMED BY ITS OWN ID (ADR-074 section 3).
//
// Three names belong to a profile's lock, and each has one source.
//
//	the id     which profile this is. The core is started with it (Config.ProfileID,
//	           or the data directory's place under profiles/<id>/data). A log-in
//	           result must name it, the hardware key of the profile is named from
//	           it, and gate.json records it.
//	the label  the name the profile's seals under its gate key, and the holders of
//	           its gate key's copies, were made under. It is recorded in gate.json
//	           when the profile is made and never changes: changing it would mean
//	           opening and sealing again everything the profile holds, and a stop
//	           part way through that is how a key is lost.
//	the hardware key name   recorded in each envelope when it is wrapped, and read
//	           from there to open it.
//
// For a profile made now the label is the id. Profiles made before the id was
// passed were all called by the last element of their data directory, which the
// Identity Agent apps that start a core make "data" for every profile, so their label is that name and stays
// that name. What moves for them is only the hardware wrap of what they hold,
// to a key of the profile's own (secureenclave.MoveWhatIsStoredToTheProfilesOwnKey).
//
// THE RULES.
//
//  1. A record is this profile's when the name it is bound to (its id, or for a
//     record with none the name in "profile") is the profile's id or one of the
//     names the profile may have been called before. Bound to an earlier name,
//     it is written once more with the id added and nothing else changed.
//  2. The label is what the record says. With no readable record it is found,
//     not assumed: the names are tried against the holder of the copy that opens
//     the profile, and then against something the profile holds sealed, and the
//     one that opens it is the label. Nothing is ever sealed under a label that
//     was not established by a record or in that way, and a missing record is
//     never written again from what was found.
//     That is for a record that is missing or cannot be parsed. A record that
//     can be read and is bound to another profile is not a missing record: the
//     directory is that profile's, so nothing in it is opened, moved or written
//     (ErrRecordIsAnothers).
//  3. The label goes into seals and holders; the id goes everywhere else. They
//     are carried apart, and neither stands in for the other.

// ErrRecordIsAnothers is what a profile answers when the gate record in its data
// directory can be read and is bound to another profile.
var ErrRecordIsAnothers = errors.New("the gate record here is another profile's")

// TheRecordIsAnothers reports whether the gate record on disk can be read and is
// bound to another profile.
func (p *Profile) TheRecordIsAnothers() bool {
	_, err := p.readRecord()
	return errors.Is(err, ErrRecordIsAnothers)
}

// OpenProfileOnceCalled is OpenProfile for a profile that may have been called
// by other names before it was called by its id: earlier lists them. A gate
// record, or a copy of the gate key, written under one of them is this
// profile's.
func OpenProfileOnceCalled(dataDir, profileID string, earlier ...string) *Profile {
	if profileID != "" {
		namedProfiles.Store(dataDir, profileID)
	}
	p := &Profile{dir: dataDir, id: profileID}
	for _, name := range earlier {
		if name != "" && name != profileID && !slices.Contains(p.earlier, name) {
			p.earlier = append(p.earlier, name)
		}
	}
	return p
}

// boundTo is the name a record is bound to: its id, or the name every record
// carried before it had one.
func (r *record) boundTo() string {
	if r.ID != "" {
		return r.ID
	}
	return r.Profile
}

func (p *Profile) theRecordIsThisProfiles(r *record) bool {
	if r.Profile == "" {
		return false
	}
	bound := r.boundTo()
	return bound == p.id || slices.Contains(p.earlier, bound)
}

// bindTheRecord writes the id into a record that is this profile's and does not
// carry it yet. Everything else in the record is kept. A record that is missing,
// unreadable or somebody else's is left exactly as it is.
func (p *Profile) bindTheRecord() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	b, err := os.ReadFile(p.path(recordFile))
	if err != nil {
		return nil
	}
	var onDisk record
	if json.Unmarshal(b, &onDisk) != nil || !p.theRecordIsThisProfiles(&onDisk) {
		return nil
	}
	if onDisk.ID == p.id && onDisk.V == currentRecordVer {
		return nil
	}
	r, err := p.readRecord()
	if err != nil {
		return nil
	}
	return p.writeRecord(r)
}

// labelsToTry is the label, or, with no readable record and none shown in this
// run, each name the profile may have been sealed under.
func (p *Profile) labelsToTry() []string {
	r, err := p.readRecord()
	if err == nil {
		return []string{r.Profile}
	}
	if errors.Is(err, ErrRecordIsAnothers) {
		return nil
	}
	p.names.Lock()
	shown := p.shownLabel
	p.names.Unlock()
	if shown != "" {
		return []string{shown}
	}
	return append([]string{p.id}, p.earlier...)
}

// labelToSealUnder is the label for something about to be written. It refuses
// when neither a record nor this run has established one.
func (p *Profile) labelToSealUnder() (string, error) {
	r, err := p.readRecord()
	if err == nil {
		return r.Profile, nil
	}
	if errors.Is(err, ErrRecordIsAnothers) {
		return "", err
	}
	p.names.Lock()
	defer p.names.Unlock()
	if p.shownLabel == "" {
		return "", errors.New("this profile's gate record is missing or unreadable, and nothing has shown which name it was sealed under, so nothing is sealed")
	}
	return p.shownLabel, nil
}

func (p *Profile) learnLabel(label string) {
	p.names.Lock()
	p.shownLabel = label
	p.names.Unlock()
}

func (p *Profile) learnOpenedUnder(name string) {
	p.names.Lock()
	p.openedUnder = &name
	p.names.Unlock()
}

func (p *Profile) keyOpenedUnder() *string {
	p.names.Lock()
	defer p.names.Unlock()
	if p.openedUnder == nil {
		return nil
	}
	name := *p.openedUnder
	return &name
}

// forget drops what an earlier run of this profile in the same process learnt.
func (p *Profile) forget() {
	p.names.Lock()
	p.shownLabel, p.openedUnder = "", nil
	p.names.Unlock()
}

// theLabelThatOpens settles the label of a profile that has just been opened
// with gk by a copy whose holder was written under heldAs. With a record it is
// the record's. With none, it is the name under which something the profile
// holds sealed opens with gk; if the profile holds something sealed and none of
// it opens under any name, the profile is not opened; if it holds nothing
// sealed, it is the name the copy's holder carried.
func (p *Profile) theLabelThatOpens(gk GK, heldAs string) (string, error) {
	r, err := p.readRecord()
	if err == nil {
		return r.Profile, nil
	}
	if errors.Is(err, ErrRecordIsAnothers) {
		return "", err
	}
	names := []string{heldAs}
	for _, n := range append([]string{p.id}, p.earlier...) {
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	anything := false
	for _, name := range names {
		found, opened := secureenclave.SomethingSealedUnderTheGateOpensWith(p.dir,
			func(sealed []byte) ([]byte, error) { return Open(gk, name, sealed) })
		if opened {
			p.learnLabel(name)
			return name, nil
		}
		anything = anything || found
	}
	if anything {
		return "", errors.New("this profile's gate record is missing, and what it holds does not open under any name it may have been sealed under")
	}
	p.learnLabel(heldAs)
	return heldAs, nil
}

// moveToTheProfilesOwnKey moves the hardware wrap of what the profile holds to
// the profile's own hardware key, at a start, before the core serves. The gate
// copy is not among them: it is read only after a passing log-in, so it moves
// then (moveTheGateCopy). A failure leaves each envelope opening as it did and
// is tried again at the next start, so it is logged and is not an error.
func (p *Profile) moveToTheProfilesOwnKey() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := os.Stat(p.path(changeJournalFile)); err == nil {
		return // a change of the secret is unfinished: nothing moves under it
	}
	moved, err := secureenclave.MoveWhatIsStoredToTheProfilesOwnKey(p.dir, p.id, []string{p.path(deviceHeldFile)})
	if moved > 0 {
		log.Printf("[lockgate] %d stored secrets of this identity were moved under its own hardware key", moved)
	}
	if err != nil {
		log.Printf("[lockgate] not everything this identity holds could be moved under its own hardware key; it opens as before, and the next start tries again: %v", err)
	}
}

// moveTheGateCopy moves the gate copy's hardware wrap to the profile's own key.
// Called by Gate.Release after the log-in result has passed and the key has been
// read from it. The stored envelope is re-wrapped as it stands, and read back
// before it replaces the file; it is never written from a key held in memory.
func (p *Profile) moveTheGateCopy() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, err := os.Stat(p.path(changeJournalFile)); err == nil {
		return
	}
	if _, err := secureenclave.MoveAHeldKeyToTheProfilesOwnKey(p.dir, p.id, p.path(gateCopyFile)); err != nil {
		log.Printf("[lockgate] the gate copy stays under the hardware key it was under; the next log-in tries again: %v", err)
	}
}

// A PROFILE THIS CORE MUST NOT SERVE.
//
// A core that is told one profile id and finds itself in another profile's data
// directory serves neither: it is locked, cannot be unlocked, and stores nothing.
// This is decided before anything in the directory is read, and in that state
// nothing in the directory is written: no record is bound, no unfinished change
// is finished, nothing moves, and no copy of a gate key is deleted.

var (
	refusedMu sync.RWMutex
	refused   = map[string]error{}
)

// NewRefusingSession is the session of a data directory this core must not
// serve, for the reason why. Its state is locked, every move is refused with
// why, and the seed layer is told the profile there is locked and must have a
// gate, so nothing is read from it and nothing is stored in it.
func NewRefusingSession(dataDir string, why error) *Session {
	if why == nil {
		why = errors.New("this identity is not served here")
	}
	drop(dataDir)
	refusedMu.Lock()
	refused[dataDir] = why
	refusedMu.Unlock()
	Require(dataDir)
	p := &Profile{dir: dataDir}
	return &Session{P: p, G: &Gate{Profile: p}, refusal: why}
}

// Refused is why this session serves nothing, nil for one that may.
func (s *Session) Refused() error { return s.refusal }

func refusalOf(dataDir string) error {
	refusedMu.RLock()
	defer refusedMu.RUnlock()
	return refused[dataDir]
}

// serve takes dataDir out of the refused set: a core started again there with
// names that agree is served.
func serve(dataDir string) {
	refusedMu.Lock()
	_, was := refused[dataDir]
	delete(refused, dataDir)
	refusedMu.Unlock()
	if was {
		requiredMu.Lock()
		delete(required, dataDir)
		requiredMu.Unlock()
	}
}

// refused is why no move of this session may go on: the core must not serve the
// directory, or the gate record in it is another profile's. Every move asks it
// first, so nothing in such a directory is opened, deleted or written.
func (s *Session) refused() error {
	if s.refusal != nil {
		return fmt.Errorf("this identity is not served: %w", s.refusal)
	}
	if _, err := s.P.readRecord(); errors.Is(err, ErrRecordIsAnothers) {
		return err
	}
	return nil
}
