package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
	"identity-agent-core/iacrypto"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// A recovery rotation a witness holds, which replaces events of a key log
// kept here, is recorded, reported once, and followed.
//
// KERI gives the keys a log committed to (its next keys) authority over the
// keys in force: a rotation they sign may stand at the place after the log's
// last establishment event and supersede the interactions signed since. That
// is how a controller takes a log back from somebody who holds its signing
// key. So a witness that holds such a rotation, where the log kept here holds
// an interaction, has shown no duplicity. It has shown that the identity was
// rotated by somebody who holds its next keys, and that this device did not
// do it: another copy of the keys did. Every verifier that follows KERI takes
// the rotation and drops the interactions, so the rotated log is the
// identity's log, and what this device signed from that place on is part of
// nothing.
//
// What is done about it:
//
//   - It is kept as an alert of kind "recovery" with the kept event, the
//     rotation and the log below them (watcher.Service.RecordProvenRecovery),
//     re-verified from those bytes before it is stored, and reported once
//     (kel_recovery_rotation_found, and the Activity list). The witness
//     proves only that it holds the rotation; the rotation's own signature,
//     by a key the kept log committed to, is the identity's part, and a
//     witness cannot make it. A rotation that does not verify records
//     nothing.
//   - From then on this device signs nothing as that identity
//     (rotatedElsewhere): it would be signing a branch no verifier holds.
//     That is so for the identity kept here, and for an owner identity, whose
//     log is not extended.
//   - For the identity kept here the witnessed log is taken up once its
//     witnesses hold it to their threshold, read and combined as a restore
//     reads it, and each event is added the one way an event signed outside
//     this core is added (commitAndNote), which sets the interactions it
//     supersedes aside and never deletes them. Taking the log up does not
//     start the device signing again. A recovery rotation exists to retire
//     the keys another copy holds, and this device is that other copy: that
//     its seed makes the new key too is exactly the case of a copy left
//     behind, or taken. It stays stopped, and goes on following the
//     witnessed log, until the identity is recovered on this device: the
//     recovery rotation a restore makes there is an establishment event of
//     its own (the mark store.IdentityState.RotatedElsewhere,
//     theMarkStillHolds, recoversTheIdentityHere).
//   - On a person's device a rotation the stored seed does not make is not
//     taken up at all, as on the commit route.
//   - An organisation whose owners name its machine's key is stopped the
//     same while the rotation is not in its kept log. Its owners made that
//     rotation, and they decide by it whether the machine signs: the rule it
//     has for that is run first (ADR-087 Amendment 6, rule 10), and where
//     the rotated log still names the machine's key the log is taken up and
//     the machine signs on, with no mark.
//
// Closing the alert does not undo any of this: it says the person has read
// it.

// errRotatedElsewhere is a request to sign as an identity whose log somebody
// else rotated (rotatedElsewhere). It is
// errKeyElsewhere, so every route answers it as it answers a key held on
// another device, which is what it has become.
var errRotatedElsewhere = fmt.Errorf("%w: a witness holds a rotation of this identity that this device did not make, "+
	"so somebody else holds its next keys, and this device signs nothing as it until the identity is recovered here", errKeyElsewhere)

// aWitnessHoldsARecovery records a recovery rotation a witness holds of aid's
// log, and has the pass that found it follow it at once
// (followARecoveryThatStands). It reports whether the finding is settled:
// false where it could not be recorded, so it is judged again after a wait.
func (s *CoreServer) aWitnessHoldsARecovery(aid string, found *witnessedFork) bool {
	if !s.recordARecovery(aid, found) {
		return false
	}
	s.witnessing.witnessMu.Lock()
	s.witnessing.recoveryFollowedAt = time.Time{}
	s.witnessing.witnessMu.Unlock()
	return true
}

// recordARecovery keeps the recovery found and says whether it is kept, by
// this call or an earlier one.
func (s *CoreServer) recordARecovery(aid string, found *witnessedFork) bool {
	if s.WatcherService == nil {
		return false
	}
	fresh, err := s.WatcherService.RecordProvenRecovery(aid, found.prior, found.kept, found.rival, found.witness)
	switch {
	case errors.Is(err, watcher.ErrNotProvenRecovery):
		log.Printf("[witness] %s holds a rotation at sequence number %d of %s that the two events alone do not prove a recovery of the log kept here: %v",
			found.witness, found.place, aid, err)
		return false
	case err != nil:
		log.Printf("[witness] the recovery rotation %s holds at sequence number %d of %s could not be recorded, and is judged again: %v",
			found.witness, found.place, aid, err)
		return false
	case fresh:
		log.Printf("[witness] %s holds a recovery rotation at sequence number %d of %s that replaces what is kept here: "+
			"another copy of its keys rotated it. Recorded, and nothing is signed as it here",
			found.witness, found.place, aid)
	}
	return true
}

// aRecoveryStandsOver says whether a recovery rotation proven of aid's log is
// not in the log kept here, and names it. While one stands, this device signs
// nothing as aid. A store that cannot be read is answered as one standing:
// the stop must not depend on a read that failed.
func (s *CoreServer) aRecoveryStandsOver(aid string) (string, bool) {
	rotation, stands, _ := s.aRecoveryStandsOverTheLog(aid)
	return rotation, stands
}

// aRecoveryStandsOverTheLog is aRecoveryStandsOver with the kept log it was
// judged on, nil where no recovery is proven of aid and so none was read.
func (s *CoreServer) aRecoveryStandsOverTheLog(aid string) (string, bool, []store.EventRecord) {
	if s.WatcherService == nil || s.DataStore == nil || aid == "" {
		return "", false, nil
	}
	proven, err := s.WatcherService.RecoveriesProvenOf(aid)
	if err != nil {
		return "", true, nil
	}
	if len(proven) == 0 {
		return "", false, nil
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return proven[0].Rotation, true, nil
	}
	for _, r := range proven {
		if r.Place < len(events) {
			if kept, _ := drivers.EventIDOfRawB64(events[r.Place].RawBytesB64); kept == r.Rotation {
				continue // taken up
			}
		}
		return r.Rotation, true, events
	}
	return "", false, events
}

// standingHere is how the identity kept here stands to a rotation made
// elsewhere: its record, the kept log it was judged on, and what stops this
// device signing as it.
type standingHere struct {
	identity *store.IdentityState
	// log is the kept log, read before identity was; nil where neither a
	// proven recovery nor a mark made it needed.
	log []store.EventRecord
	// rotation is the establishment event that stops this device, where one
	// does: a proven recovery the log does not hold (stands), or the one the
	// record is marked with (marked).
	rotation       string
	stands, marked bool
}

// theIdentityAsItStands reads the identity kept here and judges it. identity
// is nil where none is kept.
//
// THE ORDER OF THE READS IS THE RULE: the log first, the record after it.
// Taking a rotated log up marks the record and then adds the events
// (takeUpTheRecoveredLog), beside whatever is signing at that moment. So a
// record read after a log that holds a rotation taken up with a mark always
// carries that mark, or a later one. Whoever asks whether this
// device signs uses the record returned here, never one it read earlier.
//
// No lock does this instead: the engine asks for the signature over an event
// while it holds its own lock (signEventFor), and a take-up adds its events
// through that engine.
func (s *CoreServer) theIdentityAsItStands() (standingHere, error) {
	named, err := s.DataStore.GetIdentity()
	if err != nil || named == nil {
		return standingHere{}, err
	}
	aid := named.AID
	rotation, stands, events := s.aRecoveryStandsOverTheLog(aid)
	if stands {
		return standingHere{identity: named, log: events, rotation: rotation, stands: true}, nil
	}
	read := func() (*store.IdentityState, error) {
		id, err := s.DataStore.GetIdentity()
		if err == nil && (id == nil || id.AID != aid) {
			err = fmt.Errorf("the identity kept here changed while it was read")
		}
		return id, err
	}
	identity, err := read()
	if err != nil {
		return standingHere{}, err
	}
	if identity.RotatedElsewhere != "" && events == nil {
		// Marked, with no recovery proven here (an archive brings the mark
		// without the finding): the log is needed after all, and the record
		// is read again after it.
		if events, err = s.DataStore.GetEvents(aid); err != nil {
			return standingHere{identity: identity, rotation: identity.RotatedElsewhere, marked: true}, nil
		}
		if identity, err = read(); err != nil {
			return standingHere{}, err
		}
	}
	marked := theMarkStillHolds(identity.RotatedElsewhere, events)
	if marked {
		rotation = identity.RotatedElsewhere
	}
	return standingHere{identity: identity, log: events, rotation: rotation, marked: marked}, nil
}

// rotatedElsewhere says whether this device signs nothing as the identity
// kept here because somebody else rotated its key log, and names the
// establishment event that stops it: a recovery rotation proven of the log
// that the kept log does not hold yet (aRecoveryStandsOver), or the newest
// event taken up from the witnesses since (theMarkStillHolds).
func (h standingHere) rotatedElsewhere() (string, bool) {
	return h.rotation, h.stands || h.marked
}

// signsNothingAfterARotationElsewhere is rotatedElsewhere as the signer asks
// it. A recovery rotation the kept log does not hold stops every signature.
// The mark stops every signature but those of a recovery of the identity
// under way on this device (recoversTheIdentityHere), which is what ends it.
func (s *CoreServer) signsNothingAfterARotationElsewhere(h standingHere) bool {
	return h.stands || h.marked && s.witnessing.recoveringHere.Load() == 0
}

// theKeyTheLogNames is the key the kept log puts in force, where the record
// still names an earlier one, and "" where the record's own key is the one to
// sign with. An event is kept before the record follows it
// (keepCommittedEvent), so between the two the log is ahead of the record. The
// record is read after the log, so it can be the one ahead instead: the log's
// key is taken only where the record's is the key of an earlier establishment
// event of that log.
//
// It refuses, as a key held elsewhere, where the log or the record names no
// one key that signs for the identity, as after its keys were handed to its
// owners. The log is read only where a recovery is proven of it or the record
// is marked; anywhere else this is "", and the record is taken as it is.
func (h standingHere) theKeyTheLogNames() (string, error) {
	held, _ := throughNewestEstablishment(h.log)
	if len(held) == 0 {
		return "", nil
	}
	keyOf := func(ev store.EventRecord) string {
		raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		if err != nil {
			return ""
		}
		return drivers.SigningKeyOfRaw(raw)
	}
	newest := keyOf(held[len(held)-1])
	if newest == "" || h.identity.PublicKey == "" {
		return "", errKeyElsewhere
	}
	inForce, err := iacrypto.CanonicalVerkeyQB64(newest)
	if err != nil {
		return "", errKeyElsewhere // no kind of key this machine makes
	}
	recorded, err := iacrypto.CanonicalVerkeyQB64(h.identity.PublicKey)
	if err != nil || recorded == inForce {
		return "", nil
	}
	for _, ev := range held[:len(held)-1] {
		if earlier, err := iacrypto.CanonicalVerkeyQB64(keyOf(ev)); err == nil && earlier == recorded {
			return inForce, nil
		}
	}
	return "", nil
}

// recoversTheIdentityHere opens the way a device stopped for a rotation made
// elsewhere signs as the identity again: the recovery rotation a restore
// makes on it, with the person's recovery words or its owners' approval
// (rotateTheRestoredIdentity). While that rotation is being made the mark
// does not stop the signature over it; once it is kept, the kept log's newest
// establishment event is this device's own and the mark holds no longer
// (theMarkStillHolds). A rotation that fails leaves the device stopped. It
// returns what ends the allowance, and refuses where a recovery rotation
// still stands over a log that does not hold it: rotating that log here
// would sign a second event at a place the other rotation took.
func (s *CoreServer) recoversTheIdentityHere(aid string) (func(), error) {
	if rotation, stands := s.aRecoveryStandsOver(aid); stands {
		return nil, fmt.Errorf("a witness holds a rotation of this identity (%s) that the key log kept here does not hold yet, "+
			"so it is not rotated here until that log is taken up from its witnesses", rotation)
	}
	s.witnessing.recoveringHere.Add(1)
	return func() { s.witnessing.recoveringHere.Add(-1) }, nil
}

// theMarkStillHolds says whether an identity marked as rotated elsewhere by
// the event marked (store.IdentityState.RotatedElsewhere) is still stopped by
// it, over the kept log events. The mark holds while the log's newest
// establishment event is the one marked, and while the log does not hold that
// event at all, which is a take-up that stopped partway, or one under way. An
// establishment event after it was made on this device, by a recovery of the
// identity here, since every event taken up from the witnesses moves the mark
// first; that ends the stop. So the record the mark is read from must be read
// after events (theIdentityAsItStands).
func theMarkStillHolds(marked string, events []store.EventRecord) bool {
	if marked == "" {
		return false
	}
	held, _ := throughNewestEstablishment(events)
	if len(held) == 0 {
		return true
	}
	newest, _ := drivers.EventIDOfRawB64(held[len(held)-1].RawBytesB64)
	if newest == marked {
		return true
	}
	for _, ev := range held {
		if said, _ := drivers.EventIDOfRawB64(ev.RawBytesB64); said == marked {
			return false // an establishment event made here follows it
		}
	}
	return true
}

// theOwnersNameThisMachinesKey says whether aid is an organisation whose
// newest establishment event names its machine's key beside its owners'.
func (s *CoreServer) theOwnersNameThisMachinesKey(aid string) bool {
	if s.KeriDriver == nil {
		return false
	}
	kel, err := s.KeriDriver.GetKel(aid)
	if err != nil || kel == nil {
		return false
	}
	_, named := ownersWhoNameTheMachinesKey(kel.KEL)
	return named
}

// followARecovery brings the log of the identity kept here up to what its
// witnesses hold, where somebody else rotated it, and says what came of it,
// "" where the kept log holds all the witnesses were read to hold.
//
// An organisation whose owners name its machine's key runs its own rule
// first, which stops the machine where the rotated log no longer names its
// key. Where the machine is not stopped by it, the log is taken up with no
// mark: the owners' rotation names the machine's key, so the machine signs on.
//
// Any other log kept here (an owner identity's, an identity that issues, the
// record identity's, a root moved on from) is not followed: the recovery is
// recorded and reported, its log is not sent again, and an owner identity is
// not extended (aRecoveryStandsOver).
func (s *CoreServer) followARecovery(identity *store.IdentityState) string {
	aid := identity.AID
	if identity.HandedOver {
		return ""
	}
	mark := true
	if s.theOwnersNameThisMachinesKey(aid) {
		if _, err := s.stopSigningWhereTheLogDoesNotListThisMachine(); err != nil {
			return fmt.Sprintf("whether the witnessed log of %s still lists this machine's key could not be read: %v", aid, err)
		}
		if _, stopped := s.theMachineIsNoLongerListed(); stopped {
			return ""
		}
		mark = false
	}
	err := s.takeUpTheRecoveredLog(identity, mark)
	var refused *errRecoveredLogNotTakenUp
	switch {
	case errors.As(err, &refused):
		return fmt.Sprintf("the rotated log of %s is not taken up on this device, which signs nothing as it: %v", aid, err)
	case err != nil:
		return fmt.Sprintf("the rotated log of %s could not be taken up yet, and is tried again: %v", aid, err)
	}
	return ""
}

// errRecoveredLogNotTakenUp is a witnessed log this device does not take up,
// however often it is asked: it would move the identity's record to keys this
// device's seed does not make.
type errRecoveredLogNotTakenUp struct{ why error }

func (e *errRecoveredLogNotTakenUp) Error() string { return e.why.Error() }
func (e *errRecoveredLogNotTakenUp) Unwrap() error { return e.why }

// takeUpTheRecoveredLog installs what the identity's witnesses hold beyond
// the newest establishment event kept here, where somebody else rotated the
// log. It returns nil once the kept log holds all of it.
//
// What the witnesses hold is read as a restore reads it (readTheWitnessedLog):
// each copy verified, combined to the witness threshold, and a rival event at
// a place of the log kept below that establishment event is duplicity,
// answered as an error. So one witness's copy proves the rotation exists, and
// stops this device signing, but only what the threshold holds is installed.
// The events beyond are verified once more after the log kept here.
//
// Everything that can refuse an event is asked of them all before any is
// added: on a person's device every rotation among them must be one the
// stored seed makes, the key it reveals and the key it commits to
// (thisDeviceMayHold), and none may leave an owned identity with no owner.
// Then, where mark is set, the identity is marked with the newest
// establishment event among them (store.IdentityState.RotatedElsewhere)
// before the first is added. So a take-up that stops partway, for a store
// that is busy or a process that ends, leaves the device stopped
// (theMarkStillHolds) and is gone on with by the next pass, and a take-up
// that finishes leaves it stopped too.
//
// Each event is then added by commitAndNote, the one way an event signed
// outside this core is added: the engine checks its signatures against the
// keys the log committed to, the interactions a rotation supersedes are set
// aside and never deleted, and the identity's record follows the key in
// force.
func (s *CoreServer) takeUpTheRecoveredLog(identity *store.IdentityState, mark bool) error {
	s.witnessing.takingUp.Lock()
	defer s.witnessing.takingUp.Unlock()
	aid := identity.AID
	c, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return fmt.Errorf("no KERI engine here adds a signed event")
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		return fmt.Errorf("the key log kept here cannot be read: %v", err)
	}
	_, stands := s.aRecoveryStandsOver(aid)
	held, _ := throughNewestEstablishment(events)
	read := s.witnessedBeyondFor
	if read == nil {
		read = s.witnessedBeyond
	}
	beyond, err := read(aid, held)
	if err != nil {
		return tooFewWitnessesToTakeUpFrom(err)
	}
	in := drivers.ValidateKELInput{AID: aid}
	for _, ev := range held {
		raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		if err != nil {
			return fmt.Errorf("the key log kept here holds an unreadable event at %d", ev.SequenceNumber)
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, ev.ControllerSignatures())
	}
	newest := ""
	for _, rec := range beyond {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(rec["raw_bytes_b64"]))
		if err != nil {
			return fmt.Errorf("the witnessed log holds an unreadable event")
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, drivers.RecordSignatures(rec))
		if eventOf(rec).establishment() {
			newest, _ = drivers.EventIDOfRawB64(fmt.Sprint(rec["raw_bytes_b64"]))
		}
	}
	if newest == "" && stands {
		return fmt.Errorf("the witnesses of %s do not yet hold, to their threshold, the rotation one of them showed", aid)
	}
	if len(beyond) == 0 {
		return nil
	}
	// key log not taken in: this agent's own log, as its witnesses hold it further on.
	res, err := drivers.ValidateKELFromBytes(in)
	if err != nil {
		return err
	}
	if !res.KelVerified {
		return fmt.Errorf("the witnessed log beyond the one kept here does not verify: %v", res.ValidationErrors)
	}
	witnessed := in.RawEvents[len(held):]
	parsed := make([]*keri.Event, len(witnessed))
	added := 0
	for i, raw := range witnessed {
		if parsed[i], err = keri.ParseEvent(raw); err != nil {
			return err
		}
		if err := s.refuseARotationThatDropsEveryOwner(raw, parsed[i]); err != nil {
			return &errRecoveredLogNotTakenUp{why: err}
		}
		if !s.theLogAlreadyHolds(parsed[i]) {
			added++
		}
	}
	if added == 0 {
		return nil
	}
	if err := s.thisDeviceMayHold(identity, witnessed); err != nil {
		return &errRecoveredLogNotTakenUp{why: err}
	}
	if mark && newest != "" {
		if err := s.DataStore.SetRotatedElsewhere(aid, newest); err != nil {
			return fmt.Errorf("the identity could not be marked as rotated elsewhere, so nothing was taken up: %w", err)
		}
	}
	for i, raw := range witnessed {
		res, err := s.commitAndNote(c, aid, raw, parsed[i], in.Signatures[len(held)+i])
		if errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
			return &errRecoveredLogNotTakenUp{why: err}
		}
		if err != nil {
			return fmt.Errorf("the witnessed event at %d could not be added: %w", parsed[i].SN, err)
		}
		if res.Status != "recorded" && res.Status != "already_recorded" {
			return fmt.Errorf("the witnessed event at %d was not added: %s", parsed[i].SN, res.Status)
		}
	}
	s.eventSigners.Delete(aid)
	through := len(held) + len(witnessed) - 1
	log.Printf("[witness] the log the witnesses of %s hold was taken up to sequence number %d", aid, through)
	s.reportTheRecoveredLogTakenUp(aid, through, !mark)
	return nil
}

// tooFewWitnessesToTakeUpFrom words a read of the witnessed log that found
// too few witnesses for what it is here. The read is the one a restore makes,
// and its own words advise abandoning a restore, which is no advice for a
// device that only stopped signing: nothing was written, and it reads again.
func tooFewWitnessesToTakeUpFrom(err error) error {
	var wait *recovery.WaitingForWitnesses
	var waiting *recovery.ErrWaitingForWitnesses
	var never *recovery.ErrRestoreCannotFinish
	switch {
	case errors.As(err, &waiting):
		wait = &waiting.WaitingForWitnesses
	case errors.As(err, &never):
		wait = &never.WaitingForWitnesses
	default:
		return err
	}
	why := fmt.Sprintf("%d of the %d witnesses this identity names answered holding its key log, and %d must",
		wait.Answered, wait.Named, wait.Needed)
	if len(wait.Unlocated) > 0 {
		why += fmt.Sprintf("; no address is known for %s", strings.Join(wait.Unlocated, ", "))
	}
	if len(wait.Unreached) > 0 {
		why += fmt.Sprintf("; not reached: %s", strings.Join(wait.Unreached, ", "))
	}
	var tooFew *errTooFewWitnessesAnswered
	if errors.As(err, &tooFew) {
		return &errTooFewWitnessesAnswered{errors.New(why)}
	}
	return errors.New(why)
}

// thisDeviceMayHold refuses, on a person's device, witnessed events among
// which a rotation is not one the stored root seed makes, generation by
// generation from the one the identity is at (foundingproof.CheckARotation):
// the check the commit route makes of one rotation, made of them all first.
// Any other kind of device holds whatever log its identity's keys signed.
func (s *CoreServer) thisDeviceMayHold(identity *store.IdentityState, witnessed [][]byte) error {
	if !s.isAPersonsDevice() {
		return nil
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return fmt.Errorf("%w: no root seed can be read here to check the rotation against", foundingproof.ErrSeedDoesNotMakeThisKey)
	}
	defer clear(seed)
	generation := -1
	for g := 0; g <= identity.EventCount+1; g++ {
		at := *identity
		at.KeyGeneration = g
		if seedMakesKey(&at, seed) {
			generation = g
			break
		}
	}
	if generation < 0 {
		return fmt.Errorf("%w: it does not derive the key this identity is in force with", foundingproof.ErrSeedDoesNotMakeThisKey)
	}
	path := ownKeyPathOf(identity)
	for _, raw := range witnessed {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return err
		}
		if !ev.Establishment() || s.theLogAlreadyHolds(ev) {
			continue
		}
		if err := foundingproof.CheckARotation(seed, path.Index, path.Salt, generation, raw); err != nil {
			return err
		}
		generation++
	}
	return nil
}

// reportTheRecoveredLogTakenUp tells whoever is connected, and the Activity
// list, that the log was taken up, and whether this device signs as the
// identity: only an organisation's machine that its owners' rotation names
// does.
func (s *CoreServer) reportTheRecoveredLogTakenUp(aid string, through int, signs bool) {
	reason := fmt.Sprintf("the rotated key log its witnesses hold was taken up here to event %d; this device signs nothing as this identity until the identity is recovered on it", through)
	if signs {
		reason = fmt.Sprintf("the key log its owners rotated was taken up here to event %d, and names this machine's key, so it signs on", through)
	}
	payload := map[string]interface{}{"aid": aid, "reason": reason, "signs": signs}
	// Told the one way a finding about a key log is told: by the watcher
	// service that keeps the recovery, which writes it and broadcasts it.
	if s.WatcherService != nil && s.WatcherService.OnEvent != nil {
		s.WatcherService.OnEvent("kel_recovered_log_taken_up", payload)
	}
}

// followAgainAfter is how long a recovered log that could not be taken up
// waits before its witnesses are read again.
var followAgainAfter = 10 * time.Minute

// followARecoveryThatStands brings the log of the identity kept here up to
// what its witnesses hold, from the witnessing pass, while this device is
// stopped for a rotation made elsewhere: at once after a pass recorded one,
// and otherwise at most every followAgainAfter. The finding that started it
// lives only as long as the run, and the log is not sent while the device is
// stopped (sendLogToWitnesses), so this is also what finishes a take-up that
// stopped partway, after a restart too, what takes the log up once enough
// witnesses hold the rotation, and what keeps a stopped device's copy of the
// log true as whoever holds the keys goes on. What came of it is logged when
// it changes.
func (s *CoreServer) followARecoveryThatStands() {
	if s.DataStore == nil || s.WatcherService == nil {
		return
	}
	here, err := s.theIdentityAsItStands()
	if err != nil || here.identity == nil {
		return
	}
	if _, stopped := here.rotatedElsewhere(); !stopped {
		return
	}
	s.witnessing.witnessMu.Lock()
	last, now := s.witnessing.recoveryFollowedAt, witnessNow()
	if !last.IsZero() && now.Sub(last) < followAgainAfter {
		s.witnessing.witnessMu.Unlock()
		return
	}
	s.witnessing.recoveryFollowedAt = now
	s.witnessing.witnessMu.Unlock()
	why := s.followARecovery(here.identity)
	s.witnessing.witnessMu.Lock()
	changed := s.witnessing.recoveryNotFollowed != why
	s.witnessing.recoveryNotFollowed = why
	s.witnessing.witnessMu.Unlock()
	if changed && why != "" {
		log.Printf("[witness] %s", why)
	}
}

// notSentWhileRotatedElsewhere says whether aid's log is not to be sent to its
// witnesses: a recovery rotation stands over it, so what is kept here from
// that place on is a branch the rotation replaced, and sending it would only
// put that branch before witnesses that have not seen the rotation yet; or it
// is the identity kept here, taken up from its witnesses and still stopped,
// which has nothing of its own to send.
func (s *CoreServer) notSentWhileRotatedElsewhere(aid string) bool {
	if _, stands := s.aRecoveryStandsOver(aid); stands {
		return true
	}
	here, err := s.theIdentityAsItStands()
	if err != nil || here.identity == nil || here.identity.AID != aid {
		return false
	}
	_, stopped := here.rotatedElsewhere()
	return stopped
}
