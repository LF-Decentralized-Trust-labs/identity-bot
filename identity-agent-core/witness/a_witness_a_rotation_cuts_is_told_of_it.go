package witness

import (
	"context"
	"encoding/base64"
	"log"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/backoff"
)

// A rotation that cuts a witness is sent to that witness as well as to the
// witnesses it keeps and adds. The witness holds it without receipting it
// (ReceiveSignedEvent: it is not designated by the rotation), so what it holds
// and serves of the log ends at the rotation that cut it, and whoever still
// asks it learns that the log has moved on. Nothing after the rotation goes to
// it: it no longer witnesses the identity.
//
// It comes after the witnesses the log designates have been sent what they
// need, and takes at most cutTellTime of what is left, so a witness that is
// gone holds none of them up. A witness that cannot be reached is tried again
// with a growing gap, up to cutLongestWait, on the passes that send the log,
// which for the identity kept here is every tick; a start tries it again. The first try after a send is not counted: a witness answers
// an event it holds without receipting it with no receipt to confirm it by,
// so whether it holds the rotation is read from its tip on the next pass.

var (
	cutFirstWait   = 30 * time.Second
	cutLongestWait = time.Hour
	cutTellTime    = 15 * time.Second
)

// cutWitness is what this run knows of telling one witness of the rotation
// that cut it.
type cutWitness struct {
	// told is the digest of the rotation the witness is known to hold.
	told string
	// tries counts the passes that did not find it holding the rotation, and
	// notBefore is when it is tried next.
	tries     int
	notBefore time.Time
}

// witnessesCut is, for each witness a rotation of the log cut and the log's
// last event does not designate, the place of the last rotation that cut it.
// Nothing where the log cannot be read whole: a list not known is not a list
// of witnesses to send to.
func witnessesCut(signerAID string, events []SignedEvent) map[string]int {
	raw := make([][]byte, 0, len(events))
	for _, e := range events {
		b, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil || len(b) == 0 {
			return nil
		}
		raw = append(raw, b)
	}
	if len(raw) == 0 {
		return nil
	}
	byEvent := drivers.WitnessingByEvent(drivers.ValidateKELInput{AID: signerAID, RawEvents: raw})
	cut := map[string]int{}
	var before map[string]bool
	for i, e := range events {
		said, _ := drivers.EventIDOfRawB64(e.RawBytesB64)
		row, ok := byEvent[said]
		if !ok || !row.Known || row.SequenceNumber != i {
			return nil
		}
		now := map[string]bool{}
		for _, key := range row.Designated {
			now[key] = true
			delete(cut, key)
		}
		for key := range before {
			if !now[key] {
				cut[key] = i
			}
		}
		before = now
	}
	return cut
}

// TellWitnessesCut sends each witness a rotation of signerAID's log cut the
// log through that rotation, where this run does not already know it holds
// it. designated and threshold are those the log was just brought up to date
// with (BringUpToDate): what a cut witness is found holding otherwise is
// forgotten again afterwards, as BringUpToDate forgets it, since a witness
// the log no longer designates is not one it is held by or reported for.
func (s *Service) TellWitnessesCut(ctx context.Context, signerAID string, events []SignedEvent, designated []string, threshold int) {
	cut := witnessesCut(signerAID, events)
	if len(cut) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, cutTellTime)
	defer cancel()
	defer s.forgetOtherwiseExcept(signerAID, designated)
	known := s.designatedTargets(nil)
	for key, at := range cut {
		said, _ := drivers.EventIDOfRawB64(events[at].RawBytesB64)
		id := signerAID + "|" + key
		s.cutMu.Lock()
		was := s.cut[id]
		s.cutMu.Unlock()
		if _, ok := known[key]; !ok {
			// No address for it here: nobody to tell. Said once a run.
			if was.told != "unlocated" {
				log.Printf("[witness] %s was cut from the witnesses of %s, and no address is known for it here, so it is not told of the rotation", key, signerAID)
				s.cutMu.Lock()
				if s.cut == nil {
					s.cut = map[string]cutWitness{}
				}
				s.cut[id] = cutWitness{told: "unlocated"}
				s.cutMu.Unlock()
			}
			continue
		}
		if was.told == "unlocated" {
			was = cutWitness{}
		}
		if was.told == said || time.Now().Before(was.notBefore) {
			continue
		}
		held := s.bringUpToDate(ctx, signerAID, events[:at+1], []string{key}, threshold)
		s.cutMu.Lock()
		if s.cut == nil {
			s.cut = map[string]cutWitness{}
		}
		if held {
			s.cut[id] = cutWitness{told: said}
		} else {
			was.tries++
			if was.tries > 1 {
				was.notBefore = time.Now().Add(backoff.Wait(cutFirstWait, cutLongestWait, was.tries-2))
			}
			s.cut[id] = was
		}
		s.cutMu.Unlock()
	}
}
