package watcher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"
)

// Two signed events at one place of a key log are kept as a duplicity alert,
// whoever handed the second one over.
//
// A standing watcher is one source of a second event (VerifyKel). A witness
// is another: a witness keeps the event it saw first at a place (KERI's
// first-seen rule), so a witness that refuses a log's event as a place taken
// can hand over what it holds there. Whoever keeps the log judges the pair
// and, where it is a fork, has it kept here, so every proven fork is stored,
// shown and re-verified one way.
//
// Nothing is kept on anybody's word. The evidence is re-verified from its own
// bytes before it is stored (Evidence.Reverify): the log before the place
// verifies, both events are the identity's own at that place and verify
// against the key state before it, they differ, and neither is a recovery
// rotation replacing the other. A source that hands over anything less has
// shown nothing about the identity.

// ErrNotProvenFork is evidence that does not prove two events at one place.
var ErrNotProvenFork = errors.New("the two events do not prove duplicity")

// RecordProvenFork keeps an open duplicity alert for aid on two signed events
// at one place of its key log: held, the event of the log as it is kept, and
// rival, the other event at that place. prior is the kept log's signed
// messages below the place, in order, and witness is the key of the witness
// that handed the rival over, kept in the evidence. It says whether the alert
// is a new one: a fork already held by an open alert adds no second alert and
// is not reported again. ErrForkNotKept says that
// as many alerts as are kept are open, so none is about this fork: the caller
// shows it again later. On any other error the alert is held in memory, and
// holds the identifier, until the store takes it. Evidence that does not verify is ErrNotProvenFork,
// and nothing is kept.
func (s *Service) RecordProvenFork(aid string, prior [][]byte, held, rival []byte, witness string) (bool, error) {
	seq := len(prior)
	evidence := Evidence{
		Kind: "duplicity", Identifier: aid, SequenceNum: seq,
		HeldMessage:  base64.StdEncoding.EncodeToString(held),
		RivalMessage: base64.StdEncoding.EncodeToString(rival),
		Witness:      witness,
	}
	for _, m := range prior {
		evidence.PriorMessages = append(evidence.PriorMessages, base64.StdEncoding.EncodeToString(m))
	}
	if err := evidence.Reverify(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrNotProvenFork, err)
	}
	// An alert names each history by the digest of the log through the
	// contested place, as an alert a watcher's answer raised does.
	ours, err := digestThrough(prior, held, seq)
	if err != nil {
		return false, err
	}
	theirs, err := digestThrough(prior, rival, seq)
	if err != nil {
		return false, err
	}
	// Kept the one way every alert is (keepAlert), so callers shown the same
	// fork at once, and a check of a presented log that proves it at the same
	// moment, keep one alert, and it is reported from here only where the
	// alert kept is this one, when it is stored.
	kept, err := s.keepAlert(context.Background(), DuplicityAlert{
		AID: aid, SequenceNum: seq, Kind: AlertKindDuplicity, OurDigest: ours, TheirDigest: theirs,
		DetectedAt: s.now().UTC(), Evidence: evidence.json(),
	}, alertWriteBudget, func() {
		s.emit("kel_duplicity_detected", map[string]interface{}{
			"aid": aid, "seq": seq,
			"reason": fmt.Sprintf("two validly signed events at place %d of this key log, one of them held by a witness", seq),
		})
	})
	if err != nil {
		return false, err
	}
	if kept.pastBound {
		return false, ErrForkNotKept
	}
	return kept.wrote, nil
}

// digestThrough is the digest of the log made of prior and then last, through
// seq, the place last stands at: digested from the events its signed bytes
// are, as a presented log that verifies is (digestBasis).
func digestThrough(prior [][]byte, last []byte, seq int) (string, error) {
	events := make([]map[string]interface{}, 0, len(prior)+1)
	for _, m := range append(append([][]byte(nil), prior...), last) {
		raw, err := keri.EventOfMessage(m)
		if err != nil {
			return "", fmt.Errorf("an event cannot be read from its signed message: %w", err)
		}
		var ev map[string]interface{}
		if err := json.Unmarshal(raw, &ev); err != nil || ev == nil {
			return "", errors.New("an event cannot be read from its signed message")
		}
		events = append(events, ev)
	}
	return witnessproto.KelDigestAtSeq(events, seq)
}
