package server

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
	"identity-agent-core/witness"
)

// A witness that holds another event at a place of a key log kept here is
// asked for that event, and the pair is judged.
//
// A witness keeps the event it saw first at a place (KERI's first-seen rule)
// and refuses a different one there, so a witness that refuses the kept
// log's event may hold a second event the identity's key signed: duplicity.
// It may also hold nothing of the kind. So nothing is concluded from the
// refusal, or from the digest in the witness's tip. The witness is asked for
// the event it holds at that place, and the one rule for two events at one
// place (drivers.JudgeAtTakenPlace) judges it against the kept log:
//
//   - an event that does not verify against the key state before its place
//     is evidence of nothing about the identity: anybody can write bytes;
//   - an event the kept log's own recovery rotation replaces is one history
//     and its repair;
//   - an event validly signed under that key state, which is neither, is a
//     second event at the place: a fork, proven by the two events.
//
// This is the judgement of an owner identity's log (ownerLogHeldOtherwise)
// and of every other key log the witnessing worker sends
// (judgeWhatWitnessesHoldOtherwise): the Identity Agent's own identity, its
// record identity, a root it moved on from, and an identity that issues.
//
// Each side proves its part. The witness's part is only that it holds an
// event; the identity's part is its own signature on that event, which the
// witness cannot make. A witness that says it holds another event and hands
// over none that verifies has shown nothing about the identity, and the one
// thing that follows is that it is not counted among the witnesses holding
// the log (witness.Service.HeldOtherwiseBy).

// witnessedFork is two validly signed events at one place of a key log kept
// here: the kept one, and one a witness holds.
type witnessedFork struct {
	place int
	// prior is the kept log's signed messages below the place, kept is its
	// message at the place, and rival is the witness's.
	prior       [][]byte
	kept, rival []byte
}

// forkHeldByWitnesses asks the designated witnesses for the event each holds
// at place at of aid's kept log, and at the places below it while what they
// hold there differs from the kept log, and returns the first fork found:
// a witness's event at a place the kept log holds another, validly signed
// under the key state before it and not replaced by the kept log's own
// recovery rotation. A witness event that does not follow the kept log at
// its place left it earlier, so the place before is asked about too, down to
// the first event after the inception. Each witness is asked for each place
// with a time of its own. It returns nil where no fork is proven.
func (s *CoreServer) forkHeldByWitnesses(aid string, designated []string, at int) (*witnessedFork, error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, err
	}
	signed, err := store.SignedLogOf(events)
	if err != nil {
		return nil, err
	}
	messages, err := drivers.StoredLogMessages(signed)
	if err != nil {
		return nil, err
	}
	verified, err := drivers.VerifiedLogOf(aid, messages)
	if err != nil {
		return nil, err
	}
	for place := min(at, len(messages)-1); place >= 1; place-- {
		ours := verified.StateAt(uint64(place))
		differs := false
		for _, held := range s.WitnessService.EventsHeldAt(context.Background(), aid, place, designated) {
			raw, err := base64.StdEncoding.DecodeString(held.RawBytesB64)
			if err != nil {
				continue
			}
			message, err := drivers.SignedMessageAsSent(raw, store.ControllerSignaturesOf(held.Signatures, held.CesrSignature))
			if err != nil {
				continue
			}
			ev, err := keri.ParseEvent(message)
			if err != nil || ev.Identifier != aid || ev.SN != uint64(place) || (ours != nil && ours.Digest() == ev.SAID) {
				continue
			}
			differs = true
			if found, _ := drivers.JudgeAtTakenPlace(verified, messages, ev, message); found == drivers.TakenFork {
				return &witnessedFork{place: place, prior: messages[:place], kept: messages[place], rival: message}, nil
			}
		}
		if !differs {
			break
		}
	}
	return nil, nil
}

// judgeWhatWitnessesHoldOtherwise judges, for a key log kept here that is not
// an owner identity's, each witness found holding another event at one of
// its places (witness.Service.HeldOtherwiseBy), and has a proven fork kept as
// an open duplicity alert with the two signed events
// (watcher.Service.RecordProvenFork), where it is stored, shown and can be
// verified again by anyone. Each witness is asked by itself, so what one
// hands over is never taken for another's.
//
// A finding judged to its end is not judged again: a pass does not ask a
// witness again for what was already settled of it. A witness that could not
// be asked, or handed over nothing that proves a fork, is asked again, and
// not before judgeAgainAfter, so a witness that answers with bytes that prove
// nothing costs one question now and then, and not one on every pass.
func (s *CoreServer) judgeWhatWitnessesHoldOtherwise(aid string) {
	if s.WitnessService == nil || s.WatcherService == nil || s.DataStore == nil {
		return
	}
	if _, minted, err := s.DataStore.MachineOwnerIdentity(aid); err != nil || minted {
		return // an owner identity's log is judged by its own pass, under its writer's lock
	}
	for _, found := range s.WitnessService.HeldOtherwiseBy(aid) {
		if s.judgedAlready(found) {
			continue
		}
		fork, err := s.forkHeldByWitnesses(aid, []string{found.Witness}, found.SN)
		if err != nil {
			log.Printf("[witness] what %s holds at sequence number %d of %s cannot be judged against the log kept here: %v",
				found.Witness, found.SN, aid, err)
		}
		if fork == nil {
			// Nothing it handed over is a second validly signed event, so
			// nothing is recorded about the identity. It stays uncounted.
			s.judged(found, false)
			continue
		}
		fresh, err := s.WatcherService.RecordProvenFork(aid, fork.prior, fork.kept, fork.rival, found.Witness)
		switch {
		case errors.Is(err, watcher.ErrNotProvenFork):
			// Validly signed, and not a fork by the whole rule: a recovery
			// rotation the witness holds replaces the event kept here.
			log.Printf("[witness] %s holds a validly signed event at sequence number %d of %s that is not a fork of the log kept here: %v",
				found.Witness, fork.place, aid, err)
		case err != nil:
			log.Printf("[witness] the fork %s holds at sequence number %d of %s could not be recorded, and is judged again: %v",
				found.Witness, fork.place, aid, err)
			s.judged(found, false)
			continue
		case fresh:
			log.Printf("[witness] %s holds a second validly signed event at sequence number %d of %s: duplicity, recorded with both events",
				found.Witness, fork.place, aid)
		}
		s.judged(found, true)
	}
}

// judgeAgainAfter is how long a finding that could not be settled waits
// before its witness is asked again.
var judgeAgainAfter = 10 * time.Minute

// judgedOtherwise is one finding of a witness as it was last judged: settled
// for good, or to be judged again once again has passed.
type judgedOtherwise struct {
	found   witness.HeldOtherwise
	settled bool
	again   time.Time
}

// judgedAlready says whether this finding of a witness needs no judging now.
func (s *CoreServer) judgedAlready(found witness.HeldOtherwise) bool {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	was, ok := s.witnessing.judgedOtherwise[found.AID+"|"+found.Witness]
	return ok && was.found == found && (was.settled || witnessClock().Before(was.again))
}

// judged remembers how a finding was judged.
func (s *CoreServer) judged(found witness.HeldOtherwise, settled bool) {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	if s.witnessing.judgedOtherwise == nil {
		s.witnessing.judgedOtherwise = map[string]judgedOtherwise{}
	}
	s.witnessing.judgedOtherwise[found.AID+"|"+found.Witness] = judgedOtherwise{
		found: found, settled: settled, again: witnessClock().Add(judgeAgainAfter)}
}
