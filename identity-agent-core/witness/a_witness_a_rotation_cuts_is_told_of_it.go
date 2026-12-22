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
// gone holds none of them up. It is told at the address known for it now and,
// where that does not reach it, at those it had while the log named it
// (keptAddresses). The time is divided among all the addresses to be tried. A
// witness that cannot be reached is tried again with a growing gap, up to
// cutLongestWait, on the passes that send the log, which for the identity kept
// here is every tick; a start tries it again. The first try after a send is
// not counted: a witness answers an event it holds without receipting it with
// no receipt to confirm it by, so whether it holds the rotation is read from
// its tip on the next pass.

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

// toTell is a witness to be told of the rotation that cut it.
type toTell struct {
	key    string
	at     int    // the rotation's place in the log
	said   string // its digest
	places []witnessTarget
	was    cutWitness
}

// cutAndNotTold is each witness a rotation of signerAID's log cut that is due to
// be told of it: not known to hold it, with somewhere to reach it, and past the
// wait after the last try.
func (s *Service) cutAndNotTold(signerAID string, events []SignedEvent) []toTell {
	cut := witnessesCut(signerAID, events)
	if len(cut) == 0 {
		return nil
	}
	known := s.designatedTargets(nil)
	var out []toTell
	for key, at := range cut {
		said, _ := drivers.EventIDOfRawB64(events[at].RawBytesB64)
		id := signerAID + "|" + key
		s.cutMu.Lock()
		was := s.cut[id]
		s.cutMu.Unlock()
		if was.told == said || time.Now().Before(was.notBefore) {
			continue
		}
		kept, err := s.addressesKept(signerAID, key)
		if err != nil {
			log.Printf("[witness] where %s was reached for %s could not be read: %v", key, signerAID, err)
		}
		if kept.Told == said {
			continue // told in an earlier run
		}
		places := kept.whereToTell(key, known[key])
		if len(places) == 0 {
			// No address for it: nobody to tell. Said once a run.
			if was.told != "unlocated" {
				log.Printf("[witness] %s was cut from the witnesses of %s, and no address is known or kept for it here, so it is not told of the rotation", key, signerAID)
				s.noteCut(id, cutWitness{told: "unlocated"})
			}
			continue
		}
		if was.told == "unlocated" {
			was = cutWitness{}
		}
		out = append(out, toTell{key: key, at: at, said: said, places: places, was: was})
	}
	return out
}

func (s *Service) noteCut(id string, c cutWitness) {
	s.cutMu.Lock()
	defer s.cutMu.Unlock()
	if s.cut == nil {
		s.cut = map[string]cutWitness{}
	}
	s.cut[id] = c
}

// CutWitnessesToTell is whether a witness a rotation of signerAID's log cut is
// due to be told of it (TellWitnessesCut).
func (s *Service) CutWitnessesToTell(signerAID string, events []SignedEvent) bool {
	return len(s.cutAndNotTold(signerAID, events)) > 0
}

// TellWitnessesCut sends each witness a rotation of signerAID's log cut the
// log through that rotation, where it is not already known to hold it.
// designated and threshold are those the log was just brought up to date
// with (BringUpToDate): what a cut witness is found holding otherwise is
// forgotten again afterwards, as BringUpToDate forgets it, since a witness
// the log no longer designates is not one it is held by or reported for.
func (s *Service) TellWitnessesCut(ctx context.Context, signerAID string, events []SignedEvent, designated []string, threshold int) {
	left := s.cutAndNotTold(signerAID, events)
	if len(left) == 0 {
		return
	}
	defer s.forgetOtherwiseExcept(signerAID, designated)
	end := time.Now().Add(cutTellTime)
	if d, ok := ctx.Deadline(); ok && d.Before(end) {
		end = d
	}
	places := 0 // still to try, among which the time left is divided
	for _, w := range left {
		places += len(w.places)
	}
	for _, w := range left {
		if ctx.Err() != nil || !time.Now().Before(end) {
			return // not tried, so not counted as a try
		}
		held := false
		for _, at := range w.places {
			if !held {
				part, done := context.WithTimeout(ctx, time.Until(end)/time.Duration(places))
				held = s.bringUpToDate(part, signerAID, events[:w.at+1], []string{w.key}, map[string]witnessTarget{w.key: at}, threshold)
				done()
			}
			places--
		}
		now := cutWitness{told: w.said}
		if held {
			s.changeAddresses(signerAID, w.key, func(keptAddresses) keptAddresses { return keptAddresses{Told: w.said} })
		} else {
			now = w.was
			now.tries++
			if now.tries > 1 {
				now.notBefore = time.Now().Add(backoff.Wait(cutFirstWait, cutLongestWait, now.tries-2))
			}
		}
		s.noteCut(signerAID+"|"+w.key, now)
	}
}
