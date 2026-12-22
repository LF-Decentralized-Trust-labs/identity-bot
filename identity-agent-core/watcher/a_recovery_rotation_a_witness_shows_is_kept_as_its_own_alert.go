package watcher

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	keri "github.com/grapeid/keri-go"
)

// A recovery rotation a witness holds, which replaces events of a key log
// kept here, is kept as an alert of its own kind.
//
// KERI lets a rotation signed by the keys a log committed to supersede the
// interactions after the log's last establishment event. So a witness that
// holds such a rotation, where the log kept here holds an interaction, shows
// no duplicity: it shows that whoever holds the identity's next keys rotated
// the log, and that the events the rotation replaces are no longer part of
// it. Where the keeper of the log did not make that rotation, another copy of
// its keys did. That is what the person has to be told, once, and what the
// keeper acts on.
//
// As with a fork, nothing is kept on anybody's word. The evidence is the kept
// event, the rotation, and the log below them, and it is re-verified from
// those bytes before it is stored (Evidence.Reverify): the rotation verifies
// under the key state before its place, which only the holder of the next
// keys can make it do, and it replaces the kept event by KERI's own rule. A
// witness that hands over a rotation nobody signed, or one signed by any
// other key, has shown nothing about the identity.

// ErrNotProvenRecovery is evidence that does not prove a recovery rotation
// replacing an event of the log kept.
var ErrNotProvenRecovery = errors.New("the two events do not prove a recovery rotation replacing the kept event")

// RecordProvenRecovery keeps an alert of kind AlertKindRecovery for aid on a
// recovery rotation at a place of its key log where the log kept holds
// another event: held, the kept log's event at that place, and rotation, the
// rotation that replaces it and whatever the kept log holds after it. prior
// is the kept log's signed messages below the place, in order, and witness is
// the key of the witness that handed the rotation over, kept in the evidence.
// It says whether the alert is a new one: a rotation an alert already stands
// for, resolved or not, adds none and is not reported again. Evidence that
// does not verify is ErrNotProvenRecovery, and nothing is kept.
func (s *Service) RecordProvenRecovery(aid string, prior [][]byte, held, rotation []byte, witness string) (bool, error) {
	seq := len(prior)
	evidence := Evidence{
		Kind: "recovery", Identifier: aid, SequenceNum: seq,
		HeldMessage:  base64.StdEncoding.EncodeToString(held),
		RivalMessage: base64.StdEncoding.EncodeToString(rotation),
		Witness:      witness,
	}
	for _, m := range prior {
		evidence.PriorMessages = append(evidence.PriorMessages, base64.StdEncoding.EncodeToString(m))
	}
	if err := evidence.Reverify(); err != nil {
		return false, fmt.Errorf("%w: %v", ErrNotProvenRecovery, err)
	}
	ours, err := digestThrough(prior, held, seq)
	if err != nil {
		return false, err
	}
	theirs, err := digestThrough(prior, rotation, seq)
	if err != nil {
		return false, err
	}
	kept, err := s.keepAlert(context.Background(), DuplicityAlert{
		AID: aid, SequenceNum: seq, Kind: AlertKindRecovery, OurDigest: ours, TheirDigest: theirs,
		DetectedAt: s.now().UTC(), Evidence: evidence.json(),
	}, alertWriteBudget, func() {
		s.emit("kel_recovery_rotation_found", map[string]interface{}{
			"aid": aid, "seq": seq,
			"reason": fmt.Sprintf("a witness holds a rotation at place %d of this key log that replaces what is kept here from "+
				"that place: somebody who holds this identity's next keys rotated it, and it was not this device", seq),
		})
	})
	if err != nil {
		return false, err
	}
	return kept.wrote, nil
}

// ProvenRecovery is a recovery rotation proven of a key log kept here: the
// place it stands at, and its digest.
type ProvenRecovery struct {
	Place    int
	Rotation string
}

// RecoveriesProvenOf is every recovery rotation RecordProvenRecovery kept for
// aid, whether or not the person has closed its alert: closing an alert says
// they have read it, not that the rotation is undone. Whoever keeps the log
// reads it to know that a rotation it has not taken up stands over the log. One
// whose alert the store has not taken yet is among them.
//
// It is this Identity Agent's own finding about a key log it keeps, proven by
// signed events, and never what a watcher saw of a contact, so it is not
// subject to the opt-out the Disclosable reads apply.
func (s *Service) RecoveriesProvenOf(aid string) ([]ProvenRecovery, error) {
	alerts := s.heldAlerts(aid)
	stored, err := s.Store.listDuplicityAlerts(aid)
	if err != nil {
		return nil, err
	}
	var out []ProvenRecovery
	for _, a := range append(alerts, stored...) {
		if a.Kind != AlertKindRecovery {
			continue
		}
		var ev Evidence
		if err := json.Unmarshal([]byte(a.Evidence), &ev); err != nil {
			return nil, fmt.Errorf("the evidence of a recovery kept for %s cannot be read: %w", aid, err)
		}
		rotation, err := base64.StdEncoding.DecodeString(ev.RivalMessage)
		if err != nil {
			return nil, fmt.Errorf("the rotation of a recovery kept for %s cannot be read: %w", aid, err)
		}
		parsed, err := keri.ParseEvent(rotation)
		if err != nil {
			return nil, fmt.Errorf("the rotation of a recovery kept for %s cannot be read: %w", aid, err)
		}
		out = append(out, ProvenRecovery{Place: a.SequenceNum, Rotation: parsed.SAID})
	}
	return out, nil
}
