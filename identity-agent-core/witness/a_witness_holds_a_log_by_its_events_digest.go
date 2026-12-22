package witness

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"
)

// A witness holds a key log through an event when it is shown to hold that
// event: the one with that digest, at that place. A sequence number alone
// shows nothing, because two validly signed events can stand at one place (a
// second copy of the keys signing another, which is duplicity), and a witness
// keeps whichever it saw first (KERI's first-seen rule). So a witness is
// counted as holding a log's event only by
//
//   - its fresh signed tip naming that event's place and digest, or
//   - its receipt for that event, which is its signature over the event's bytes.
//
// A witness whose tip names another digest at a place of the log is sent the
// log's event at that place and judges it as it judges any event: a recovery
// rotation replaces the interactions it holds from there, and anything else
// it refuses as a place already taken, keeping a validly signed one as
// evidence. Where it refuses, the kept log may have been recovered by a
// rotation below that place which the witness has not seen, so the kept
// log's rotations below it are sent (sendRecovery), and the events after one
// the witness takes follow. A witness that still refuses is one that holds
// another event there: it is never counted, and it is recorded
// (HeldOtherwiseBy) and reported (witness_holds_another_event).
//
// A witness judges a delegated rotation at a taken place by its own log
// alone, and refuses it: whether it may replace what is held turns on the
// delegator's log. A delegated identity recovered that way is reported here
// as held otherwise by a witness that held the interactions replaced.

// confirmation is the newest event of a key log a witness was last shown to
// hold, and when.
type confirmation struct {
	sn   int
	said string
	at   time.Time
}

// RecheckWitnessesEvery is how long what a witness was shown to hold is
// trusted before the witness is asked again.
var RecheckWitnessesEvery = time.Hour

// keptPlaces is the digest each event of a log states, by sequence number,
// and the place of its last event: -1 when that one cannot be read.
func keptPlaces(events []SignedEvent) (kept map[int]string, tip int) {
	kept, tip = map[int]string{}, -1
	for i, e := range events {
		raw, err := base64.StdEncoding.DecodeString(e.RawBytesB64)
		if err != nil {
			continue
		}
		var ev map[string]interface{}
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		sn, err := eventSeq(ev)
		if err != nil {
			continue
		}
		kept[sn] = eventSAID(ev)
		if i == len(events)-1 {
			tip = sn
		}
	}
	return kept, tip
}

// heldTo is the place through which a witness is shown to hold the log whose
// digests by place are kept: the place of the newest event it was shown to
// hold, when that event is the log's own there. It is -1 when nothing is
// known, when what is known is older than RecheckWitnessesEvery (so a witness
// that has fallen behind, restored from an older copy, say, is asked again
// and filled), and when the witness holds another event at that place.
func (s *Service) heldTo(aid, witnessKey string, kept map[int]string) int {
	v, ok := s.confirmed.Load(aid + "|" + witnessKey)
	if !ok {
		return -1
	}
	c := v.(confirmation)
	if time.Since(c.at) > RecheckWitnessesEvery {
		return -1
	}
	if said, ok := kept[c.sn]; !ok || said == "" || said != c.said {
		return -1
	}
	return c.sn
}

// confirm records a receipt showing a witness holds the event said at sn of a
// key log: never lowered by one, and the time it was last shown kept. A
// witness that gave its receipt for the log's own event holds no other there.
func (s *Service) confirm(aid, witnessKey string, sn int, said string) {
	key := aid + "|" + witnessKey
	s.otherwise.Delete(key)
	for {
		now := confirmation{sn: sn, said: said, at: time.Now()}
		v, loaded := s.confirmed.LoadOrStore(key, now)
		if !loaded {
			return
		}
		if old := v.(confirmation); old.sn > sn {
			now.sn, now.said = old.sn, old.said
		}
		if s.confirmed.CompareAndSwap(key, v, now) {
			return
		}
	}
}

// heldNow records the newest event a witness says, in a signed tip, it holds
// of a key log now: what it says, higher or lower than before. A tip that
// says nothing of the log as it is kept (one past its last event) is recorded
// with a place of -1.
func (s *Service) heldNow(aid, witnessKey string, sn int, said string) {
	s.confirmed.Store(aid+"|"+witnessKey, confirmation{sn: sn, said: said, at: time.Now()})
}

// HeldOtherwise is a designated witness that holds another event than a kept
// key log's at one of the log's places: a sign of duplicity, which whoever
// keeps the log judges. Its events from that place on do not reach that
// witness, and it is not counted as holding them.
type HeldOtherwise struct {
	// AID is the identity whose log it is, and Witness the witness's key.
	AID, Witness string
	// SN is the place, and Kept the digest of the kept log's event there.
	SN   int
	Kept string
	// Held is the digest the witness signed, in its tip, for that place. It is
	// empty when the witness's tip was past that place: the witness then
	// refused the kept event as a place taken without naming what it holds.
	Held string
	// SeenAt is when the witness last refused the kept event.
	SeenAt time.Time
}

// HeldOtherwiseBy is each designated witness last found holding another event
// than aid's kept log at one of its places, in the order of their keys. A
// witness later shown to hold the kept event (the log was recovered, or the
// witness was) is no longer among them.
func (s *Service) HeldOtherwiseBy(aid string) []HeldOtherwise {
	var out []HeldOtherwise
	s.otherwise.Range(func(k, v interface{}) bool {
		if strings.HasPrefix(k.(string), aid+"|") {
			out = append(out, v.(HeldOtherwise))
		}
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Witness < out[j].Witness })
	return out
}

// forgetOtherwiseExcept drops what was found of witnesses aid's log no longer
// designates: a witness cut from the list is not one the log is held by, or
// reported for.
func (s *Service) forgetOtherwiseExcept(aid string, designated []string) {
	named := map[string]bool{}
	for _, key := range designated {
		named[aid+"|"+key] = true
	}
	s.otherwise.Range(func(k, _ interface{}) bool {
		if key := k.(string); strings.HasPrefix(key, aid+"|") && !named[key] {
			s.otherwise.Delete(key)
		}
		return true
	})
}

// foundOtherwise says whether a witness is already recorded as holding
// another event than the kept one, said, at sn.
func (s *Service) foundOtherwise(aid, witnessKey string, sn int, said string) bool {
	v, ok := s.otherwise.Load(aid + "|" + witnessKey)
	if !ok {
		return false
	}
	was := v.(HeldOtherwise)
	return was.SN == sn && was.Kept == said
}

// sendRecovery is tried when a witness refused the kept event at below as a
// place taken. A recovery rotation replaces the interactions a witness holds
// from its own place on, so where the kept log holds one below that place
// which the witness has not seen, the witness refuses every kept event after
// it until it has taken the rotation. Each rotation of the kept log below
// that place is sent, the nearest first, until the witness's fresh signed
// tip is one of them: the witness then holds the kept log to that place, at,
// and the events after it can follow. A rotation the witness refuses is
// passed over for the one before (it follows a rotation the witness lacks). One it answers with a receipt while its tip
// stays elsewhere is a rotation it already held, so the two logs part after
// it, and nothing is recovered.
//
// judged is false when the search could not be finished: a send failed, or
// the witness did not answer with its tip. Nothing is concluded then, and a
// later pass searches again.
func (s *Service) sendRecovery(ctx context.Context, w witnessTarget, key, aid string, events []SignedEvent, below int, designatedAt func(said string) []string) (at int, ok, judged bool) {
	for i := len(events) - 1; i >= 0; i-- {
		raw, err := base64.StdEncoding.DecodeString(events[i].RawBytesB64)
		if err != nil {
			return 0, false, false
		}
		var ev map[string]interface{}
		if json.Unmarshal(raw, &ev) != nil {
			return 0, false, false
		}
		sn, err := eventSeq(ev)
		if err != nil {
			return 0, false, false
		}
		if kind, _ := ev["t"].(string); sn >= below || sn < 1 || (kind != "rot" && kind != "drt") {
			continue
		}
		said := eventSAID(ev)
		if said == "" {
			return 0, false, false
		}
		got, err := s.SendEventToWitness(ctx, witnessRoot(w), key, aid, events[i], designatedAt(said))
		if refusedByWitness(err) {
			continue
		}
		if err != nil && !errors.Is(err, ErrNoReceipt) {
			return 0, false, false
		}
		tip, asked := s.askTip(ctx, w, key, aid)
		if !asked {
			return 0, false, false
		}
		if tip.SN != sn || tip.SAID != said {
			return 0, false, true
		}
		if err == nil && !got.Held {
			_ = s.receive(said, key, got.Receipt, raw)
		}
		s.heldNow(aid, key, sn, said)
		return sn, true, true
	}
	return 0, false, true
}

// refusedByWitness says whether err is a witness's own judgement against an
// event (its place is taken, or it does not follow what the witness holds),
// as against a send that failed or a witness that is not this log's.
func refusedByWitness(err error) bool {
	if err == nil || errors.Is(err, ErrNotWitnessing) || errors.Is(err, ErrNoReceipt) {
		return false
	}
	var refusal *witnessRefusal
	if errors.As(err, &refusal) {
		return refusal.status == http.StatusBadRequest || refusal.status == http.StatusConflict
	}
	return errors.Is(err, ErrPlaceTaken) || strings.HasPrefix(err.Error(), "rejected:")
}

// holdsAnother records that a witness refused the kept event at sn as a place
// taken, and reports it the first time it is found, and again only when what
// was found changes.
func (s *Service) holdsAnother(aid, witnessKey string, sn int, kept, held string) {
	key := aid + "|" + witnessKey
	found := HeldOtherwise{AID: aid, Witness: witnessKey, SN: sn, Kept: kept, Held: held, SeenAt: time.Now()}
	was, again := s.otherwise.Swap(key, found)
	if again {
		if w := was.(HeldOtherwise); w.SN == sn && w.Kept == kept && w.Held == held {
			return
		}
	}
	if held == "" {
		log.Printf("[witness] %s refused the kept event at sequence number %d of %s (%s) as a place taken", witnessKey, sn, aid, kept)
	} else {
		log.Printf("[witness] %s holds %s at sequence number %d of %s, and refused the event kept here (%s) as a place taken: a sign of duplicity",
			witnessKey, held, sn, aid, kept)
	}
	if s.OnEvent != nil {
		s.OnEvent("witness_holds_another_event", map[string]interface{}{
			"aid": aid, "witness_aid": witnessKey, "sequence_number": sn,
			"kept_said": kept, "held_said": held,
		})
	}
}
