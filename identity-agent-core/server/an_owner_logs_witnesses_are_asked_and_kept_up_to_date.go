package server

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// An owner identity's witnesses are asked before its log is extended, and
// kept up to date with it after (ADR-087 decisions 4, 10 and 12).
//
// This is ownerLogWitnesses as a running core has it. The writer asks it
// under its lock, before it reserves a place, whether the log it keeps is the
// one the witnesses hold, and after it keeps an event, to have that event
// sent to them until they hold it.
//
// What the witnesses say, and what it means:
//
//   - A witness that answers with a tip this device's kept log holds, at the
//     same place and with the same digest, agrees. One that holds less is
//     behind, and the queue brings it up to date.
//   - A witness that answers with a tip past the kept log, or a different
//     digest at a place the kept log holds, holds a log another copy of this
//     device extended. Nothing is signed. Where the witnesses also hand over a
//     validly signed event at a place the kept log holds a different one, two
//     events at one place are proven (ADR-075), and the owner identity is
//     recorded as duplicitous there. A witness that is merely ahead proves no
//     second event, so nothing is recorded. Where what the witnesses hand
//     over is a recovery rotation that replaces events kept here, it is no
//     duplicity (KERI lets the keys a log committed to supersede the
//     interactions after its last establishment event): the owner identity
//     is not marked duplicitous, the rotation is recorded and reported as
//     every other key log's is, and this device does not extend the log
//     again, whether or not its witnesses answer (aRecoveryStandsOver).
//   - A witness that does not answer says nothing. The device's own kept copy
//     is enough to anchor on, and the anchor is confirmed when the queue
//     drains (decision 12, and "Witnesses cannot be reached" in its way out).
//   - An owner identity that names no witnesses is anchored and never
//     confirmed (decision 4). Nothing is asked and nothing is queued.
//
// The queue is the witnessing worker (witnesses_hold_the_identitys_own_log.go)
// with a job for the owner identity's log, and the kept log is what makes it
// last: the writer asks for every kept event again each time the core starts
// (reloadOwnerLogs), so an event a witness has not taken is sent again after a
// restart as well as on passes before one. A job ends only once every witness
// the log names signs a fresh tip that is the kept log's last event, digest
// included (passOwnerLog), so a log fully held is not sent again on every
// tick, and one a witness holds otherwise is not taken for held. A job not
// ended is tried again with a growing gap, and never given up.

// ownerLogWitnessesOf is ownerLogWitnesses in a running core: the owner
// identity's own witnesses, asked through this core's witness service.
type ownerLogWitnessesOf struct{ s *CoreServer }

// errOwnerLogHeldOtherwise is an owner identity's witnesses holding its log
// further than, or other than, this device keeps it: another copy of this
// device extended it. This device does not extend it.
var errOwnerLogHeldOtherwise = errors.New("the owner identity's witnesses hold its key log further than, " +
	"or other than, this device keeps it, so another copy has extended it and this one does not")

// continuesFromWhatTheyHold refuses only on what an answering witness says:
// a tip past the kept log, or another digest at a place the kept log holds.
// Silence is not a refusal, because the kept log is this device's own copy.
func (w ownerLogWitnessesOf) continuesFromWhatTheyHold(owner string, kept *drivers.DriverKelResponse) error {
	s := w.s
	// A rotation of this owner identity that somebody else made, proven by
	// a witness that holds it, stands whether or not a witness answers now.
	if rotation, stands := s.aRecoveryStandsOver(owner); stands {
		return errOwnerLogRotatedElsewhere(rotation)
	}
	designated, _, err := s.ownerLogWitnessing(owner)
	if err != nil {
		return fmt.Errorf("%w: %v", errOwnerLogCannotBeExtended, err)
	}
	if len(designated) == 0 || s.WitnessService == nil {
		// None named: anchored and never confirmed. None can be asked from a
		// core with no witness service: as a witness that is silent.
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), witnessAskTimeout)
	defer cancel()
	held, _ := s.WitnessService.KelHeldByEach(ctx, owner, designated)
	at, why := placeHeldOtherwise(digestsOfKel(kept), held)
	if at < 0 {
		return nil
	}
	return s.ownerLogHeldOtherwise(owner, designated, at, why)
}

// await has the witnessing worker send owner's kept log to its witnesses
// until they hold it. It is one job for the whole log, so asking for an event
// already queued queues nothing more.
func (w ownerLogWitnessesOf) await(owner string, _ int) error {
	designated, toad, err := w.s.ownerLogWitnessing(owner)
	if err != nil {
		return err
	}
	// With no witness service nothing can be sent now. The kept log is asked
	// for again when the core starts, which is when there is one.
	w.s.witnessOwnerLog(owner, designated, toad)
	return nil
}

// ownerLogWitnessing is the witnesses owner's kept log names at its last
// event, and the threshold it asks of them, read by the one rule every key
// log's witnesses are read by (drivers.WitnessingByEvent). A log whose list
// cannot be read is an error, never one that names nobody.
func (s *CoreServer) ownerLogWitnessing(owner string) ([]string, int, error) {
	raw, err := s.keyLogOf(owner)
	if err != nil {
		return nil, 0, err
	}
	var last drivers.EventWitnessing
	found := false
	for _, row := range drivers.WitnessingByEvent(drivers.ValidateKELInput{AID: owner, RawEvents: raw}) {
		if !found || row.SequenceNumber > last.SequenceNumber {
			last, found = row, true
		}
	}
	if !found || !last.Known || last.SequenceNumber != len(raw)-1 {
		return nil, 0, fmt.Errorf("the witnesses the key log of %s names cannot be read from it", owner)
	}
	return last.Designated, last.Threshold, nil
}

// digestsOfKel is the digest of each event of a held log, by place.
func digestsOfKel(kel *drivers.DriverKelResponse) []string {
	out := make([]string, len(kel.KEL))
	for i, ev := range kel.KEL {
		out[i], _ = ev["d"].(string)
	}
	return out
}

// placeHeldOtherwise is the lowest place of the kept log, whose digests by
// place are kept, at which an answering witness's tip shows another history:
// a different digest at the tip's own place, or, for a tip past the kept log,
// the kept log's last place. It is -1 when every answer agrees or is behind,
// and why says what was found.
func placeHeldOtherwise(kept []string, held map[string]witness.HeldTip) (at int, why string) {
	at = -1
	keys := make([]string, 0, len(held))
	for key := range held {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		tip := held[key]
		place := -1
		switch {
		case tip.SN < 0:
			continue // holds nothing yet: behind
		case tip.SN >= len(kept):
			place = len(kept) - 1
			if at < 0 || place < at {
				why = fmt.Sprintf("witness %s holds it to sequence number %d, and this device keeps it to %d",
					key, tip.SN, len(kept)-1)
			}
		case kept[tip.SN] != tip.SAID:
			place = tip.SN
			if at < 0 || place < at {
				why = fmt.Sprintf("witness %s holds %s at sequence number %d, and this device keeps %s there",
					key, tip.SAID, tip.SN, kept[tip.SN])
			}
		default:
			continue // holds the kept log, or the start of it
		}
		if at < 0 || place < at {
			at = place
		}
	}
	return at, why
}

// errOwnerLogRotatedElsewhere is the refusal to extend an owner identity's log
// that somebody else rotated: it is errOwnerLogHeldOtherwise, and names the
// rotation.
func errOwnerLogRotatedElsewhere(rotation string) error {
	return fmt.Errorf("%w: a witness holds a rotation of it (%s) that this device did not make and that replaces events "+
		"kept here, so somebody else holds its next keys, and this device does not extend its log",
		errOwnerLogHeldOtherwise, rotation)
}

// ownerLogHeldOtherwise is the refusal for witnesses that hold owner's log
// otherwise than it is kept, from place at down. Where a witness hands over a
// validly signed event that is a fork of the kept log (forkHeldByWitnesses),
// the owner identity is recorded as duplicitous at that place. Where it hands
// over a recovery rotation that replaces events kept here, that is recorded
// as a recovery (recordARecovery) and never as duplicity, and the log is not
// extended while it stands.
func (s *CoreServer) ownerLogHeldOtherwise(owner string, designated []string, at int, why string) error {
	refused := fmt.Errorf("%w: %s, so this device does not extend this owner identity's log again, "+
		"and a fresh owner identity takes its place (ADR-087 decision 10)", errOwnerLogHeldOtherwise, why)
	fork, _, _ := s.forkHeldByWitnesses(forkWalk{ctx: context.Background()}, owner, designated, at)
	if fork == nil {
		return refused
	}
	if fork.replaces {
		if !s.recordARecovery(owner, fork) {
			return refused
		}
		rotation, _ := s.aRecoveryStandsOver(owner)
		return errOwnerLogRotatedElsewhere(rotation)
	}
	s.ownerLogHook(func(h *ownerLogHooks) func(string) { return h.beforeMark })(owner)
	if err := s.DataStore.MarkMachineOwnerIdentityDuplicitous(owner, fork.place); err != nil {
		return err
	}
	return fmt.Errorf("%w: a witness holds a second validly signed event at sequence number %d of %s",
		store.ErrOwnerIdentityDuplicitous, fork.place, owner)
}

// ownerLogStanding is what an owner identity's witnesses make of its kept
// log, as ADR-087 decision 3 names it.
type ownerLogStanding string

const (
	// ownerLogAnchored is a log this device keeps and signed, which its
	// witnesses have not yet been shown to hold whole, or which names none.
	ownerLogAnchored ownerLogStanding = "anchored"
	// ownerLogConfirmed is a log the witnesses it names hold whole, by their
	// own fresh signed tips, to the threshold it names.
	ownerLogConfirmed ownerLogStanding = "confirmed"
)

// ownerLogStandingOf says whether owner's kept log is confirmed or only
// anchored. Confirmed asks the witnesses now (decision 4: "each log's latest
// state as its own witnesses hold it, asked for by the verifier"), and needs
// as many as the log's threshold, and at least one, to sign a tip that is the
// kept log's own last event. A log that names no witnesses is anchored and
// never confirmed. Witnesses that hold the log otherwise than it is kept are
// an error, never either answer.
func (s *CoreServer) ownerLogStandingOf(owner string) (ownerLogStanding, error) {
	events, err := s.DataStore.GetEvents(owner)
	if err != nil {
		return "", err
	}
	if len(events) == 0 {
		return "", fmt.Errorf("%w: no key log is kept for %s", errOwnerLogCannotBeExtended, owner)
	}
	designated, toad, err := s.ownerLogWitnessing(owner)
	if err != nil {
		return "", err
	}
	if len(designated) == 0 || s.WitnessService == nil {
		return ownerLogAnchored, nil
	}
	kept := make([]string, len(events))
	for i, ev := range events {
		kept[i], _ = drivers.EventIDOfRawB64(ev.RawBytesB64)
	}
	ctx, cancel := context.WithTimeout(context.Background(), witnessAskTimeout)
	defer cancel()
	held, _ := s.WitnessService.KelHeldByEach(ctx, owner, designated)
	if at, why := placeHeldOtherwise(kept, held); at >= 0 {
		return "", fmt.Errorf("%w: %s", errOwnerLogHeldOtherwise, why)
	}
	whole := 0
	for _, tip := range held {
		if tip.SN == len(kept)-1 && tip.SAID == kept[len(kept)-1] {
			whole++
		}
	}
	if whole >= max(toad, 1) {
		return ownerLogConfirmed, nil
	}
	return ownerLogAnchored, nil
}
