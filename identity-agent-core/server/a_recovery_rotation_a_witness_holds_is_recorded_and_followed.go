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
//   - From then on this device signs nothing as that identity with the key
//     the rotation retired (aRecoveryStandsOver): it would be signing a
//     branch no verifier holds. That is so for the identity kept here, and
//     for an owner identity, whose log is not extended.
//   - For the identity kept here the witnessed log is taken up once its
//     witnesses hold it to their threshold, read and combined as a restore
//     reads it, and each event is added the one way an event signed outside
//     this core is added (commitAndNote), which sets the interactions it
//     supersedes aside and never deletes them. The device signs again only
//     where the key the log now puts in force is one its own seed makes. On
//     a person's device a rotation the seed does not make is not taken up at
//     all, as on the commit route, so the device stays stopped until it is
//     recovered.
//   - An organisation whose owners name its machine's key is left to the
//     rule it already has for exactly this (ADR-087 Amendment 6, rule 10),
//     run at once.
//
// Closing the alert does not undo any of this: it says the person has read
// it. Only the kept log holding the rotation ends the stop.

// errRotatedElsewhere is a request to sign as an identity whose log somebody
// else rotated, where the rotation is not yet in the log kept here. It is
// errKeyElsewhere, so every route answers it as it answers a key held on
// another device, which is what it has become.
var errRotatedElsewhere = fmt.Errorf("%w: a witness holds a rotation of this identity that this device did not make, "+
	"so somebody else holds its next keys, and this device signs nothing as it until its log holds that rotation", errKeyElsewhere)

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
			"another copy of its keys rotated it. Recorded, and nothing is signed as it here until its log holds that rotation",
			found.witness, found.place, aid)
	}
	return true
}

// aRecoveryStandsOver says whether a recovery rotation proven of aid's log is
// not in the log kept here, and names it. While one stands, this device signs
// nothing as aid. A store that cannot be read is answered as one standing:
// the stop must not depend on a read that failed.
func (s *CoreServer) aRecoveryStandsOver(aid string) (string, bool) {
	if s.WatcherService == nil || s.DataStore == nil || aid == "" {
		return "", false
	}
	proven, err := s.WatcherService.RecoveriesProvenOf(aid)
	if err != nil {
		return "", true
	}
	if len(proven) == 0 {
		return "", false
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return proven[0].Rotation, true
	}
	for _, r := range proven {
		if r.Place < len(events) {
			if kept, _ := drivers.EventIDOfRawB64(events[r.Place].RawBytesB64); kept == r.Rotation {
				continue // taken up
			}
		}
		return r.Rotation, true
	}
	return "", false
}

// rotatedElsewhere is aRecoveryStandsOver for the identity kept here, as the
// signer asks it: the rotation that stops this device signing as identity. An
// organisation whose owners name its machine's key is not stopped by it: its
// own rule decides (rule 10), by the mark that rule keeps.
func (s *CoreServer) rotatedElsewhere(identity *store.IdentityState) (string, bool) {
	rotation, stands := s.aRecoveryStandsOver(identity.AID)
	if !stands || s.theOwnersNameThisMachinesKey(identity.AID) {
		return "", false
	}
	return rotation, true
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

// followARecovery acts on a recovery proven of the log of the identity kept
// here, and says what came of it, "" where its log now holds the rotation.
// Its witnessed log is taken up (takeUpTheRecoveredLog), or, for an
// organisation whose owners name its machine's key, its own rule is run now.
//
// Any other log kept here (an owner identity's, an identity that issues, a
// root moved on from) is not followed: the recovery is recorded and reported,
// its log is not sent again, and an owner identity is not extended
// (aRecoveryStandsOver).
func (s *CoreServer) followARecovery(identity *store.IdentityState) string {
	aid := identity.AID
	if identity.HandedOver {
		return ""
	}
	if s.theOwnersNameThisMachinesKey(aid) {
		if _, err := s.stopSigningWhereTheLogDoesNotListThisMachine(); err != nil {
			return fmt.Sprintf("whether the witnessed log of %s still lists this machine's key could not be read: %v", aid, err)
		}
		return ""
	}
	took, err := s.takeUpTheRecoveredLog(identity)
	var refused *errRecoveredLogNotTakenUp
	switch {
	case errors.As(err, &refused):
		return fmt.Sprintf("the rotated log of %s is not taken up on this device, which signs nothing as it: %v", aid, err)
	case err != nil:
		return fmt.Sprintf("the rotated log of %s could not be taken up yet, and is tried again: %v", aid, err)
	case !took:
		return fmt.Sprintf("the log taken up for %s does not hold every rotation shown of it yet, and is read again", aid)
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
// the newest establishment event kept here, where a recovery rotation stands
// over the log kept. It reports whether the log kept now holds every recovery
// proven of it.
//
// What the witnesses hold is read as a restore reads it (readTheWitnessedLog):
// each copy verified, combined to the witness threshold, and a rival event at
// a place of the log kept below that establishment event is duplicity,
// answered as an error. So one witness's copy proves the rotation exists, and
// stops this device signing, but only what the threshold holds is installed.
// The events beyond are verified once more after the log kept here.
//
// Each is then added by commitAndNote, the one way an event signed outside
// this core is added: the engine checks its signatures against the keys the
// log committed to, the interactions a rotation supersedes are set aside and
// never deleted, and the identity's record follows the key in force and, where
// this device's seed makes that key, its generation. A rotation that would
// leave an owned identity with no owner is refused as on the commit route. On
// a person's device every rotation among them must be one the stored seed
// makes, the key it reveals and the key it commits to, checked for them all
// before any is added, so a log is never taken up part of the way to a key
// that a later rotation of it already retired.
func (s *CoreServer) takeUpTheRecoveredLog(identity *store.IdentityState) (bool, error) {
	s.witnessing.takingUp.Lock()
	defer s.witnessing.takingUp.Unlock()
	aid := identity.AID
	if _, stands := s.aRecoveryStandsOver(aid); !stands {
		return true, nil
	}
	c, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return false, fmt.Errorf("no KERI engine here adds a signed event")
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil || len(events) == 0 {
		return false, fmt.Errorf("the key log kept here cannot be read: %v", err)
	}
	held, _ := throughNewestEstablishment(events)
	read := s.witnessedBeyondFor
	if read == nil {
		read = s.witnessedBeyond
	}
	beyond, err := read(aid, held)
	if err != nil {
		return false, tooFewWitnessesToTakeUpFrom(err)
	}
	in := drivers.ValidateKELInput{AID: aid}
	for _, ev := range held {
		raw, err := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		if err != nil {
			return false, fmt.Errorf("the key log kept here holds an unreadable event at %d", ev.SequenceNumber)
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, ev.ControllerSignatures())
	}
	rotations := 0
	for _, rec := range beyond {
		raw, err := base64.StdEncoding.DecodeString(fmt.Sprint(rec["raw_bytes_b64"]))
		if err != nil {
			return false, fmt.Errorf("the witnessed log holds an unreadable event")
		}
		in.RawEvents = append(in.RawEvents, raw)
		in.Signatures = append(in.Signatures, drivers.RecordSignatures(rec))
		if eventOf(rec).establishment() {
			rotations++
		}
	}
	if rotations == 0 {
		return false, fmt.Errorf("the witnesses of %s do not yet hold, to their threshold, the rotation one of them showed", aid)
	}
	res, err := drivers.ValidateKELFromBytes(in)
	if err != nil {
		return false, err
	}
	if !res.KelVerified {
		return false, fmt.Errorf("the witnessed log beyond the one kept here does not verify: %v", res.ValidationErrors)
	}
	witnessed := in.RawEvents[len(held):]
	if err := s.thisDeviceMayHold(identity, witnessed); err != nil {
		return false, &errRecoveredLogNotTakenUp{why: err}
	}
	for i, raw := range witnessed {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return false, err
		}
		if err := s.refuseARotationThatDropsEveryOwner(raw, ev); err != nil {
			return false, &errRecoveredLogNotTakenUp{why: err}
		}
		res, err := s.commitAndNote(c, aid, raw, ev, in.Signatures[len(held)+i])
		if errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) {
			return false, &errRecoveredLogNotTakenUp{why: err}
		}
		if err != nil {
			return false, fmt.Errorf("the witnessed event at %d could not be added: %w", ev.SN, err)
		}
		if res.Status != "recorded" && res.Status != "already_recorded" {
			return false, fmt.Errorf("the witnessed event at %d was not added: %s", ev.SN, res.Status)
		}
	}
	s.eventSigners.Delete(aid)
	_, stands := s.aRecoveryStandsOver(aid)
	if !stands {
		signs := "and this device signs as it with the key the log now puts in force"
		if err := s.keyCanSign(); err != nil {
			signs = "and this device signs nothing as it: " + err.Error()
		}
		log.Printf("[witness] the log the witnesses of %s hold was taken up to sequence number %d, %s",
			aid, len(held)+len(witnessed)-1, signs)
		s.reportTheRecoveredLogTakenUp(aid, len(held)+len(witnessed)-1, s.keyCanSign() == nil)
	}
	return !stands, nil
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
// identity again.
func (s *CoreServer) reportTheRecoveredLogTakenUp(aid string, through int, signs bool) {
	reason := fmt.Sprintf("the rotated key log its witnesses hold was taken up here to event %d, and this device signs with the key now in force", through)
	if !signs {
		reason = fmt.Sprintf("the rotated key log its witnesses hold was taken up here to event %d; the key now in force is not this device's, so it signs nothing as this identity", through)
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

// followARecoveryThatStands takes up, from the witnessing pass, the witnessed
// log of the identity kept here while a recovery stands over it: at once
// after a pass recorded one, and otherwise at most every followAgainAfter.
// The finding that started it lives only as long as the run, and the log is
// not sent while the recovery stands (sendLogToWitnesses), so this is also
// what brings a stopped device's log up to date after a restart, and once
// enough witnesses hold the rotation. What came of it is logged when it
// changes.
func (s *CoreServer) followARecoveryThatStands() {
	if s.DataStore == nil || s.WatcherService == nil {
		return
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return
	}
	if _, stands := s.aRecoveryStandsOver(identity.AID); !stands {
		return
	}
	s.witnessing.witnessMu.Lock()
	last, now := s.witnessing.recoveryFollowedAt, witnessClock()
	if !last.IsZero() && now.Sub(last) < followAgainAfter {
		s.witnessing.witnessMu.Unlock()
		return
	}
	s.witnessing.recoveryFollowedAt = now
	s.witnessing.witnessMu.Unlock()
	why := s.followARecovery(identity)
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
// put that branch before witnesses that have not seen the rotation yet. An
// organisation whose owners name its machine's key goes on as its own rule
// says.
func (s *CoreServer) notSentWhileRotatedElsewhere(aid string) bool {
	_, stands := s.aRecoveryStandsOver(aid)
	return stands && !s.theOwnersNameThisMachinesKey(aid)
}
