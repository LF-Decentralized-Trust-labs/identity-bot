package server

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"sort"
	"strings"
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
// place, asked both ways (drivers.JudgeHeldAtTakenPlace), judges it against
// the kept log:
//
//   - an event that does not verify against the key state before its place
//     is evidence of nothing about the identity: anybody can write bytes;
//   - an event the kept log's own recovery rotation replaces is one history
//     and its repair;
//   - a recovery rotation that replaces what the kept log holds from that
//     place on is the same the other way round: no duplicity, and the sign
//     that whoever holds the identity's next keys rotated the log
//     (a_recovery_rotation_a_witness_holds_is_recorded_and_followed.go);
//   - an event validly signed under that key state, which is none of these,
//     is a second event at the place: a fork, proven by the two events.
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
	// witness is the key of the witness that handed the rival over.
	witness string
	// replaces says the rival is a recovery rotation that replaces what the
	// kept log holds from the place on (drivers.TakenReplaces): not a fork.
	replaces bool
}

// forkWalk bounds a search for a fork (forkHeldByWitnesses).
type forkWalk struct {
	// ctx ends the search when it is done; each question still has a time of
	// its own within it.
	ctx context.Context
	// most is the most places asked about in one search, and 0 is no limit.
	// A search that stops at it says where the next one goes on from.
	most int
}

// forkHeldByWitnesses asks the designated witnesses for the event each holds
// at place at of aid's kept log, and at the places below it while what they
// hold there differs from the kept log, and returns the first found of: a
// fork, a witness's event at a place the kept log holds another, validly
// signed under the key state before it and not replaced by the kept log's own
// recovery rotation; or a recovery rotation a witness holds that replaces
// what the kept log holds from that place on (replaces is set). At one place
// a fork is returned before a recovery, whichever witness holds which. A
// witness event that does not follow the kept log at its place left it
// earlier, so the place before is asked about too, down to the first event
// after the inception. Each witness is asked by itself, for each place with
// a time of its own, so what is found names the witness that handed it over.
// It returns nil where neither is proven.
//
// A bounded search (walk.most above 0) also ends at a place where what a
// witness holds names the kept log's event below it as the one it follows
// and is still no fork: the two part there, so nothing below can differ. A
// search cut short, by its limit or its context, returns in next the place
// the next search goes on from, and otherwise 0.
func (s *CoreServer) forkHeldByWitnesses(walk forkWalk, aid string, designated []string, at int) (fork *witnessedFork, next int, err error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, 0, err
	}
	signed, err := store.SignedLogOf(events)
	if err != nil {
		return nil, 0, err
	}
	messages, err := drivers.StoredLogMessages(signed)
	if err != nil {
		return nil, 0, err
	}
	// key log not taken in: a log this agent keeps its own events in.
	verified, err := drivers.VerifiedLogOf(aid, messages)
	if err != nil {
		return nil, 0, err
	}
	asked := 0
	for place := min(at, len(messages)-1); place >= 1; place-- {
		if walk.ctx.Err() != nil || (walk.most > 0 && asked >= walk.most) {
			return nil, place, nil
		}
		asked++
		ours := verified.StateAt(uint64(place))
		below := verified.StateAt(uint64(place - 1))
		differs, partsHere := false, false
		var recovery *witnessedFork
		for _, witnessKey := range designated {
			handed := s.WitnessService.EventsHeldAt(walk.ctx, aid, place, []string{witnessKey})
			if walk.most > 0 && walk.ctx.Err() != nil {
				return nil, place, nil // cut short while asking: this place is asked about again
			}
			for _, held := range handed {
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
				switch found, _ := drivers.JudgeHeldAtTakenPlace(verified, messages, ev, message); found {
				case drivers.TakenFork:
					return &witnessedFork{place: place, prior: messages[:place], kept: messages[place], rival: message, witness: witnessKey}, 0, nil
				case drivers.TakenReplaces:
					if recovery == nil {
						recovery = &witnessedFork{place: place, prior: messages[:place], kept: messages[place], rival: message,
							witness: witnessKey, replaces: true}
					}
				}
				if below != nil && ev.PriorSAID == below.Digest() {
					partsHere = true
				}
			}
		}
		if recovery != nil {
			return recovery, 0, nil
		}
		if !differs || (walk.most > 0 && partsHere) {
			break
		}
	}
	return nil, 0, nil
}

// judgeWhatWitnessesHoldOtherwise judges, for a key log kept here that is not
// an owner identity's, each witness found holding another event at one of
// its places (witness.Service.HeldOtherwiseBy), and has a proven fork kept as
// an open duplicity alert with the two signed events
// (watcher.Service.RecordProvenFork), where it is stored, shown and can be
// verified again by anyone. A recovery rotation the witness holds that
// replaces events kept here is kept as an alert of its own kind and acted on
// (aWitnessHoldsARecovery). Each witness is asked by itself, so what one
// hands over is never taken for another's.
//
// What a witness can cost is bounded. A finding judged to its end is not
// judged again: a pass does not ask a witness again for what was already
// settled of it. A witness that could not be asked, or handed over nothing
// that proves a fork, is asked again, and not before judgeAgainAfter. One
// judgement asks about at most judgePlacesAtOnce places and goes on from
// there the next time, and the judging after a pass has a time of its own
// (judgeLogsSent), so it takes none from what the pass sends.
//
// A fork whose kept event is a delegated rotation is not recorded: whether a
// delegated rotation replaces what a witness holds turns on the delegator's
// log, which this judgement does not read.
func (s *CoreServer) judgeWhatWitnessesHoldOtherwise(ctx context.Context, aid string) {
	if s.WitnessService == nil || s.WatcherService == nil || s.DataStore == nil {
		return
	}
	if _, minted, err := s.DataStore.MachineOwnerIdentity(aid); err != nil || minted {
		return // an owner identity's log is judged by its own pass, under its writer's lock
	}
	findings := s.WitnessService.HeldOtherwiseBy(aid)
	s.forgetJudgementsExcept(aid, findings)
	for _, held := range findings {
		found := findingOf(held)
		from, due := s.dueForJudging(found, held.SN)
		if !due {
			continue
		}
		fork, next, err := s.forkHeldByWitnesses(forkWalk{ctx: ctx, most: judgePlacesAtOnce.get()}, aid, []string{held.Witness}, from)
		if err != nil {
			log.Printf("[witness] what %s holds at sequence number %d of %s cannot be judged against the log kept here: %v",
				held.Witness, held.SN, aid, err)
		}
		if fork == nil {
			// Nothing it handed over is a second validly signed event, so
			// nothing is recorded about the identity. It stays uncounted.
			s.judged(found, false, next)
			continue
		}
		if fork.replaces {
			s.judged(found, s.aWitnessHoldsARecovery(aid, fork), 0)
			continue
		}
		if ev, err := keri.ParseEvent(fork.kept); err != nil || ev.Ilk == "drt" {
			log.Printf("[witness] %s holds another validly signed event at sequence number %d of %s, where a delegated rotation is kept: not judged without the delegator's log",
				held.Witness, fork.place, aid)
			s.judged(found, true, 0)
			continue
		}
		fresh, err := s.WatcherService.RecordProvenFork(aid, fork.prior, fork.kept, fork.rival, held.Witness)
		switch {
		case errors.Is(err, watcher.ErrNotProvenFork):
			// Validly signed, and not a fork the two events prove by
			// themselves: a rotation the witness holds where the log kept
			// here goes on to an establishment event of its own.
			log.Printf("[witness] %s holds a validly signed event at sequence number %d of %s that the two events alone do not prove a fork of the log kept here: %v",
				held.Witness, fork.place, aid, err)
		case err != nil:
			log.Printf("[witness] the fork %s holds at sequence number %d of %s could not be recorded, and is judged again: %v",
				held.Witness, fork.place, aid, err)
			s.judged(found, false, 0)
			continue
		case fresh:
			log.Printf("[witness] %s holds a second validly signed event at sequence number %d of %s: duplicity, recorded with both events",
				held.Witness, fork.place, aid)
		}
		s.judged(found, true, 0)
	}
}

// judgeLogsSent judges what witnesses hold otherwise of each key log a pass
// sent, in a time of its own for them all.
func (s *CoreServer) judgeLogsSent(running context.Context, sent map[string]bool) {
	if len(sent) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(running, judgingTime.get())
	defer cancel()
	aids := make([]string, 0, len(sent))
	for aid := range sent {
		aids = append(aids, aid)
	}
	sort.Strings(aids)
	for _, aid := range aids {
		s.judgeWhatWitnessesHoldOtherwise(ctx, aid)
	}
}

// judgingTime is how long the judging after one pass may take.
var judgingTime = settingOf(time.Minute)

// forgetJudgementsExcept drops what was remembered of aid's witnesses that
// are no longer found holding its log otherwise.
func (s *CoreServer) forgetJudgementsExcept(aid string, findings []witness.HeldOtherwise) {
	still := map[string]bool{}
	for _, f := range findings {
		still[f.AID+"|"+f.Witness] = true
	}
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	for key := range s.witnessing.judgedOtherwise {
		if strings.HasPrefix(key, aid+"|") && !still[key] {
			delete(s.witnessing.judgedOtherwise, key)
		}
	}
}

// judgeAgainAfter is how long a finding that could not be settled waits
// before its witness is asked again, and judgePlacesAtOnce the most places
// of a log one judgement asks a witness about.
var (
	judgeAgainAfter   = settingOf(10 * time.Minute)
	judgePlacesAtOnce = settingOf(16)
)

// otherwiseFinding is what was found of a witness, as a judgement is
// remembered by: the log, the witness, the place, and the two digests. When
// it was last seen is no part of it, since that moves on every pass.
type otherwiseFinding struct {
	aid, witness string
	sn           int
	kept, held   string
}

func findingOf(h witness.HeldOtherwise) otherwiseFinding {
	return otherwiseFinding{aid: h.AID, witness: h.Witness, sn: h.SN, kept: h.Kept, held: h.Held}
}

// judgedOtherwise is how a finding was last judged: settled for good, or to
// be judged again once again has passed, from place next where the last
// judgement was cut short (0: from the finding's own place).
type judgedOtherwise struct {
	found   otherwiseFinding
	settled bool
	again   time.Time
	next    int
}

// dueForJudging says whether a finding is to be judged now, and from which
// place: at, or where a judgement cut short left off.
func (s *CoreServer) dueForJudging(found otherwiseFinding, at int) (from int, due bool) {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	was, ok := s.witnessing.judgedOtherwise[found.aid+"|"+found.witness]
	if !ok || was.found != found {
		return at, true
	}
	if was.settled || witnessNow().Before(was.again) {
		return 0, false
	}
	if was.next > 0 && was.next < at {
		return was.next, true
	}
	return at, true
}

// judged remembers how a finding was judged.
func (s *CoreServer) judged(found otherwiseFinding, settled bool, next int) {
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	if s.witnessing.judgedOtherwise == nil {
		s.witnessing.judgedOtherwise = map[string]judgedOtherwise{}
	}
	s.witnessing.judgedOtherwise[found.aid+"|"+found.witness] = judgedOtherwise{
		found: found, settled: settled, again: witnessNow().Add(judgeAgainAfter.get()), next: next}
}
