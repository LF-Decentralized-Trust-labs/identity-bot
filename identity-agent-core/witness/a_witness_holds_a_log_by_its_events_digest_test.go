package witness

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// holding is an identity whose events a test builds, a witness for it, and a
// device that keeps a log of the identity and sends it to that witness.
type holding struct {
	t      *testing.T
	id     *identity
	w      *Service
	wkey   string
	sender *Service
	found  []map[string]interface{}
	// posts counts the events sent to the witness.
	posts int
	// the events as the first copy of the keys signed them, by place
	first []SignedEvent
}

func signedEvent(raw []byte, sig string) SignedEvent {
	return SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(raw), CesrSignature: sig}
}

// newHolding is an identity with its inception and n interactions after it,
// none of them at the witness yet.
func newHolding(t *testing.T, n int) *holding {
	t.Helper()
	w := witnessFor(t)
	wkey, err := w.OurWitnessAID()
	if err != nil {
		t.Fatal(err)
	}
	id, icp, icpSig := newIdentity(t)
	witnessesFor(t, w, id.prefix)
	id.kept(icp)
	h := &holding{t: t, id: id, w: w, wkey: wkey, first: []SignedEvent{signedEvent(icp, icpSig)}}
	for sn := 1; sn <= n; sn++ {
		raw, sig := id.interaction(sn, `{"i":"EA","s":"0","d":"EA"}`)
		id.kept(raw)
		h.first = append(h.first, signedEvent(raw, sig))
	}
	sender, mc := testService(t)
	mc.contacts["EWitness"] = store.ContactRecord{AID: "EWitness", OobiURL: "http://w.test", IsWitness: true}
	_ = sender.Store.SaveContactMeta(ContactMeta{ContactAID: "EWitness", WitnessKey: wkey})
	sender.FetchTip = func(_ context.Context, url string) (TipAnswer, error) {
		_, nonce, _ := strings.Cut(url, "?nonce=")
		return w.KelTip(id.prefix, nonce, true)
	}
	sender.PostEvent = func(_ context.Context, _ string, body []byte) (map[string]interface{}, error) {
		h.posts++
		var req struct {
			AID   string   `json:"aid"`
			Event string   `json:"event_b64"`
			Sigs  []string `json:"cesr_signatures"`
		}
		_ = json.Unmarshal(body, &req)
		raw, _ := base64.StdEncoding.DecodeString(req.Event)
		return w.ReceiveSignedEvent(req.AID, raw, req.Sigs)
	}
	sender.OnEvent = func(kind string, payload map[string]interface{}) {
		if kind == "witness_holds_another_event" {
			h.found = append(h.found, payload)
		}
	}
	h.sender = sender
	return h
}

// witnessTakes has the witness take events, as sent by whichever copy of the
// keys reached it first.
func (h *holding) witnessTakes(events ...SignedEvent) {
	h.t.Helper()
	for _, e := range events {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		mustReceive(h.t, h.w, h.id.prefix, raw, e.CesrSignature)
	}
}

// another is a second validly signed interaction at sn, following the same
// event before it as the first copy's: what a second copy of the keys signs.
func (h *holding) another(sn int) SignedEvent {
	raw, sig := h.id.interaction(sn, `{"i":"EB","s":"0","d":"EB"}`)
	return signedEvent(raw, sig)
}

func (h *holding) said(e SignedEvent) string {
	raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
	return parsed(h.t, raw).SAID
}

func (h *holding) heldAtWitness() []string {
	h.t.Helper()
	held, err := h.w.Store.GetKelEvents(h.id.prefix)
	if err != nil {
		h.t.Fatal(err)
	}
	out := make([]string, len(held))
	for i, e := range held {
		out[i] = e.EventSAID
	}
	return out
}

// A second copy of the keys (a device restored from a backup, say) signed
// another event at the log's last place, and reached the witness first. The
// witness holds a log exactly as long as the one kept here, and is not
// counted as holding it: it is sent the kept event, refuses it, keeps it as
// evidence, and is reported as holding another event there.
func TestAWitnessHoldingAnotherEventAtTheLastPlaceDoesNotHoldTheLog(t *testing.T) {
	h := newHolding(t, 2)
	theirs := h.another(2)
	h.witnessTakes(h.first[0], h.first[1], theirs)
	witnesses := []string{h.wkey}

	if h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness holding another event at the last place was taken to hold the log")
	}
	if h.sender.HoldsThreshold(h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness holding another event at the last place was counted to the threshold")
	}
	if held, settled := h.sender.HeldThrough(context.Background(), h.id.prefix, h.first, witnesses, 1); held || !settled {
		t.Fatalf("asked for its tip, a witness holding another event there: held=%v settled=%v", held, settled)
	}
	found := h.sender.HeldOtherwiseBy(h.id.prefix)
	if len(found) != 1 || found[0].Witness != h.wkey || found[0].SN != 2 ||
		found[0].Kept != h.said(h.first[2]) || found[0].Held != h.said(theirs) {
		t.Fatalf("the witness was not recorded as holding another event at place 2: %+v", found)
	}
	// The witness was sent the kept event and keeps it as evidence of duplicity.
	conflicts, err := h.w.Store.GetKelConflicts(h.id.prefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(conflicts) != 1 || conflicts[0].EventSAID != h.said(h.first[2]) || conflicts[0].HeldSAID != h.said(theirs) {
		t.Fatalf("the witness does not keep the kept event as evidence: %+v", conflicts)
	}
	// Found again on the next pass, and reported once.
	if h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("the second pass took the witness to hold the log")
	}
	if len(h.found) != 1 || h.found[0]["sequence_number"] != 2 || h.found[0]["witness_aid"] != h.wkey ||
		h.found[0]["held_said"] != h.said(theirs) || h.found[0]["kept_said"] != h.said(h.first[2]) {
		t.Fatalf("reported %d times: %+v", len(h.found), h.found)
	}
}

// The same from the other copy's side. A device restored from a backup keeps
// the log to place 1 and signs its own event at place 2, where the witness
// already holds the first copy's, and more after it. The witness's tip is
// past the restored log's last place, and it does not hold that log.
func TestAWitnessWhoseTipIsPastALogItDoesNotHoldIsNotCounted(t *testing.T) {
	h := newHolding(t, 3)
	h.witnessTakes(h.first...)
	restored := []SignedEvent{h.first[0], h.first[1], h.another(2)}
	witnesses := []string{h.wkey}

	if h.sender.BringUpToDate(context.Background(), h.id.prefix, restored, witnesses, 1) {
		t.Fatal("a witness whose tip is past the log was taken to hold an event it does not")
	}
	if h.sender.HoldsThreshold(h.id.prefix, restored, witnesses, 1) {
		t.Fatal("it was counted to the threshold")
	}
	if held, settled := h.sender.HeldThrough(context.Background(), h.id.prefix, restored, witnesses, 1); held || !settled {
		t.Fatalf("asked for its tip: held=%v settled=%v", held, settled)
	}
	found := h.sender.HeldOtherwiseBy(h.id.prefix)
	if len(found) != 1 || found[0].SN != 2 || found[0].Kept != h.said(restored[2]) || found[0].Held != "" {
		t.Fatalf("the witness was not recorded as holding another event at place 2: %+v", found)
	}
	if conflicts, _ := h.w.Store.GetKelConflicts(h.id.prefix); len(conflicts) != 1 || conflicts[0].EventSAID != h.said(restored[2]) {
		t.Fatalf("the witness does not keep the restored copy's event as evidence: %+v", conflicts)
	}
	if len(h.found) != 1 {
		t.Fatalf("reported %d times", len(h.found))
	}
	// A witness the log no longer names is no longer reported for it.
	h.sender.BringUpToDate(context.Background(), h.id.prefix, restored, nil, 1)
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 {
		t.Fatalf("a witness the log no longer names is still reported: %+v", found)
	}
}

// A witness that holds more of the same log than is kept here (another device
// of the identity signed since) holds the kept log, and is shown to by its
// receipt for the kept log's last event, not by how far its tip goes.
func TestAWitnessFurtherAlongTheSameLogHoldsIt(t *testing.T) {
	h := newHolding(t, 3)
	h.witnessTakes(h.first...)
	behind := h.first[:2]
	witnesses := []string{h.wkey}

	// Its tip alone, past the kept log, shows nothing of the event at the kept
	// log's last place.
	if held, settled := h.sender.HeldThrough(context.Background(), h.id.prefix, behind, witnesses, 1); held || !settled {
		t.Fatalf("a tip past the log was counted: held=%v settled=%v", held, settled)
	}
	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, behind, witnesses, 1) {
		t.Fatal("a witness that gave its receipt for the kept log's last event does not hold the log")
	}
	if !h.sender.HoldsThreshold(h.id.prefix, behind, witnesses, 1) {
		t.Fatal("it is not counted to the threshold")
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 || len(h.found) != 0 {
		t.Fatalf("a witness holding the same log was reported: %+v", found)
	}
	if conflicts, _ := h.w.Store.GetKelConflicts(h.id.prefix); len(conflicts) != 0 {
		t.Fatalf("the witness kept a repeat as a conflict: %+v", conflicts)
	}
}

// A recovery rotation stands at the place of an interaction the witness
// holds. The witness's tip is at the log's last place with another digest, so
// the rotation is sent, the witness takes it in the interaction's place, and
// then holds the log. Nothing is reported.
func TestARecoveryRotationReachesAWitnessHoldingTheInteractionItReplaces(t *testing.T) {
	h := newHolding(t, 2)
	h.witnessTakes(h.first...)
	rot, rotSig := h.id.rotation(2, 1)
	recovered := []SignedEvent{h.first[0], h.first[1], signedEvent(rot, rotSig)}
	witnesses := []string{h.wkey}

	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, recovered, witnesses, 1) {
		t.Fatal("the witness does not hold the recovered log")
	}
	if held := h.heldAtWitness(); len(held) != 3 || held[2] != h.said(recovered[2]) {
		t.Fatalf("the recovery rotation never reached the witness, which holds %v", held)
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 || len(h.found) != 0 {
		t.Fatalf("a recovery was reported as a witness holding another event: %+v", found)
	}
}

// recoveredAt is the kept log after a recovery: the first copy's events below
// sn, a rotation at sn, and n interactions after it.
func (h *holding) recoveredAt(sn, n int) []SignedEvent {
	h.t.Helper()
	h.id.saids = h.id.saids[:sn]
	rot, rotSig := h.id.rotation(sn, h.id.gen+1)
	h.id.kept(rot)
	h.id.gen++
	out := append(append([]SignedEvent{}, h.first[:sn]...), signedEvent(rot, rotSig))
	for i := 1; i <= n; i++ {
		raw, sig := h.id.interaction(sn+i, `{"i":"EC","s":"0","d":"EC"}`)
		h.id.kept(raw)
		out = append(out, signedEvent(raw, sig))
	}
	return out
}

func (h *holding) saidsOf(events []SignedEvent) []string {
	out := make([]string, len(events))
	for i, e := range events {
		out[i] = h.said(e)
	}
	return out
}

// The kept log was recovered by a rotation below where the witness's log
// ends, and has gone on since. An event after the rotation is refused until
// the witness has taken the rotation, so the rotation is sent first and what
// follows it after: whether the kept log ends at the witness's tip, past it,
// or short of it.
func TestARecoveryRotationBelowTheWitnessesTipIsSentBeforeWhatFollowsIt(t *testing.T) {
	for name, c := range map[string]struct{ witnessHolds, after int }{
		"the kept log ends at the witness's tip":   {3, 1},
		"the kept log goes past the witness's tip": {3, 2},
		"the witness's tip is past the kept log":   {5, 1},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHolding(t, c.witnessHolds)
			h.witnessTakes(h.first...)
			recovered := h.recoveredAt(2, c.after)
			witnesses := []string{h.wkey}

			if !h.sender.BringUpToDate(context.Background(), h.id.prefix, recovered, witnesses, 1) {
				t.Fatal("the witness does not hold the recovered log")
			}
			if held, want := h.heldAtWitness(), h.saidsOf(recovered); strings.Join(held, " ") != strings.Join(want, " ") {
				t.Fatalf("the witness holds %v, and the kept log is %v", held, want)
			}
			if !h.sender.HoldsThreshold(h.id.prefix, recovered, witnesses, 1) {
				t.Fatal("it is not counted to the threshold")
			}
			if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 || len(h.found) != 0 {
				t.Fatalf("a recovery was reported as a witness holding another event: %+v", found)
			}
		})
	}
}

// A send that fails while the recovery rotation is looked for concludes
// nothing: the witness is not recorded as holding another event, and the
// next pass sends the rotation.
func TestAFailedSendOfARecoveryRotationIsTriedAgain(t *testing.T) {
	h := newHolding(t, 3)
	h.witnessTakes(h.first...)
	recovered := h.recoveredAt(2, 1)
	witnesses := []string{h.wkey}
	post := h.sender.PostEvent
	h.sender.PostEvent = func(ctx context.Context, url string, body []byte) (map[string]interface{}, error) {
		if h.posts == 1 { // the rotation, after the refused event past it
			h.posts++
			return nil, &witnessRefusal{status: http.StatusTooManyRequests, body: `{"error":"Rate limited"}`}
		}
		return post(ctx, url, body)
	}
	if h.sender.BringUpToDate(context.Background(), h.id.prefix, recovered, witnesses, 1) {
		t.Fatal("the witness was taken to hold a log whose rotation never reached it")
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 || len(h.found) != 0 {
		t.Fatalf("a send that failed was concluded from: %+v", found)
	}
	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, recovered, witnesses, 1) {
		t.Fatal("the next pass did not deliver the recovered log")
	}
	if held, want := h.heldAtWitness(), h.saidsOf(recovered); strings.Join(held, " ") != strings.Join(want, " ") {
		t.Fatalf("the witness holds %v, and the kept log is %v", held, want)
	}
}

// The same search against a witness reached over the wire, whose refusals
// come back as an HTTP status and a body: a rotation it refuses with 400 or
// 409 is passed over for the one before, and any other status ends the
// search with nothing concluded.
func TestARotationRefusedOverTheWireIsPassedOver(t *testing.T) {
	for status, judgement := range map[int]bool{
		http.StatusBadRequest: true, http.StatusConflict: true,
		http.StatusForbidden: false, http.StatusTooManyRequests: false, http.StatusInternalServerError: false,
	} {
		if got := refusedByWitness(&witnessRefusal{status: status, body: `{"error":"rejected"}`}); got != judgement {
			t.Fatalf("a %d read as the witness's judgement: %v", status, got)
		}
	}
	h := newHolding(t, 4)
	h.witnessTakes(h.first...)
	h.first = h.recoveredAt(1, 1)
	twice := h.recoveredAt(3, 1)
	post := h.sender.PostEvent
	h.sender.PostEvent = func(ctx context.Context, url string, body []byte) (map[string]interface{}, error) {
		out, err := post(ctx, url, body)
		switch {
		case err == nil:
			return out, nil
		case errors.Is(err, errPlaceTaken):
			return nil, &witnessRefusal{status: http.StatusConflict, body: `{"error":"duplicate_sequence","details":"event already stored"}`}
		default:
			return nil, &witnessRefusal{status: http.StatusBadRequest, body: `{"error":"rejected"}`}
		}
	}
	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, twice, []string{h.wkey}, 1) {
		t.Fatal("the witness does not hold the log recovered twice")
	}
	if held, want := h.heldAtWitness(), h.saidsOf(twice); strings.Join(held, " ") != strings.Join(want, " ") {
		t.Fatalf("the witness holds %v, and the kept log is %v", held, want)
	}
}

// Two recoveries, the second above the first, neither of which the witness
// has seen: the later rotation is refused until the earlier one is taken, so
// the earlier one is found and sent.
func TestTheEarliestRecoveryRotationTheWitnessLacksIsFound(t *testing.T) {
	h := newHolding(t, 4)
	h.witnessTakes(h.first...)
	once := h.recoveredAt(1, 1) // icp, rot@1, ixn@2
	h.first = once
	twice := h.recoveredAt(3, 1) // icp, rot@1, ixn@2, rot@3, ixn@4
	witnesses := []string{h.wkey}

	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, twice, witnesses, 1) {
		t.Fatal("the witness does not hold the log recovered twice")
	}
	if held, want := h.heldAtWitness(), h.saidsOf(twice); strings.Join(held, " ") != strings.Join(want, " ") {
		t.Fatalf("the witness holds %v, and the kept log is %v", held, want)
	}
}

// The witness holds the kept log's rotation and another event after it. The
// rotation is sent once, in case the witness lacked it, is found held, and
// the witness is recorded as holding another event; a pass after that sends
// the one kept event and looks no further.
func TestARotationTheWitnessHoldsRecoversNothing(t *testing.T) {
	h := newHolding(t, 1)
	kept := h.recoveredAt(1, 1) // icp, rot@1, ixn@2
	h.witnessTakes(kept[0], kept[1])
	h.id.saids = h.id.saids[:2]
	theirs := h.another(2)
	h.witnessTakes(theirs)
	witnesses := []string{h.wkey}

	if h.sender.BringUpToDate(context.Background(), h.id.prefix, kept, witnesses, 1) {
		t.Fatal("a witness holding another event after the rotation was taken to hold the log")
	}
	found := h.sender.HeldOtherwiseBy(h.id.prefix)
	if len(found) != 1 || found[0].SN != 2 || found[0].Kept != h.said(kept[2]) || found[0].Held != h.said(theirs) {
		t.Fatalf("the witness was not recorded as holding another event at place 2: %+v", found)
	}
	if h.posts != 2 {
		t.Fatalf("sent %d events finding it, want the kept event and the rotation below it", h.posts)
	}
	h.sender.BringUpToDate(context.Background(), h.id.prefix, kept, witnesses, 1)
	if h.posts != 3 {
		t.Fatalf("a pass after the finding sent %d events, want 1", h.posts-2)
	}
	if held := h.heldAtWitness(); len(held) != 3 || held[2] != h.said(theirs) {
		t.Fatalf("the witness's own log changed: %v", held)
	}
}

// Two histories that parted before the witness's tip. The witness's tip is
// short of the kept log's last place and names a digest the kept log does not
// have there: nothing is sent past it as though it followed, and the witness
// is recorded as holding another event at its tip's place.
func TestAWitnessOnAnotherHistoryBelowItsTipIsNotSentWhatFollows(t *testing.T) {
	h := newHolding(t, 1)
	other1 := h.another(1)
	h.witnessTakes(h.first[0], other1)
	// The witness goes on along the other history, to place 2.
	raw, _ := base64.StdEncoding.DecodeString(other1.RawBytesB64)
	ours := h.id.saids[1]
	h.id.kept(raw)
	other2raw, other2sig := h.id.interaction(2, `{"i":"EB","s":"0","d":"EB"}`)
	h.witnessTakes(signedEvent(other2raw, other2sig))
	// The kept log goes on along its own, to place 3.
	h.id.saids = append(h.id.saids[:1], ours)
	kept := append([]SignedEvent{}, h.first...)
	for sn := 2; sn <= 3; sn++ {
		raw, sig := h.id.interaction(sn, `{"i":"EA","s":"0","d":"EA"}`)
		h.id.kept(raw)
		kept = append(kept, signedEvent(raw, sig))
	}
	witnesses := []string{h.wkey}

	if h.sender.BringUpToDate(context.Background(), h.id.prefix, kept, witnesses, 1) {
		t.Fatal("a witness on another history was taken to hold the log")
	}
	found := h.sender.HeldOtherwiseBy(h.id.prefix)
	if len(found) != 1 || found[0].SN != 2 || found[0].Kept != h.said(kept[2]) || found[0].Held != parsed(t, other2raw).SAID {
		t.Fatalf("the witness was not recorded as holding another event at its tip: %+v", found)
	}
	if held := h.heldAtWitness(); len(held) != 3 || held[2] != parsed(t, other2raw).SAID {
		t.Fatalf("the witness's own log changed: %v", held)
	}
}

// A witness found holding another event that later holds the kept one (it
// was restored, or reset) is counted again and is no longer reported.
func TestAWitnessThatComesToHoldTheKeptEventIsCountedAgain(t *testing.T) {
	h := newHolding(t, 2)
	h.witnessTakes(h.first[0], h.first[1], h.another(2))
	witnesses := []string{h.wkey}
	if h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness holding another event at the last place was taken to hold the log")
	}
	if _, err := h.w.Store.(*SQLiteStore).db.Exec(`DELETE FROM witness_kel_events WHERE signer_aid = ? AND sequence_num >= 2`, h.id.prefix); err != nil {
		t.Fatal(err)
	}
	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness that took the kept event does not hold the log")
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 {
		t.Fatalf("still recorded as holding another event: %+v", found)
	}
	if !h.sender.HoldsThreshold(h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("it is not counted to the threshold")
	}
}

// The same, where the witness came to hold the kept event without being sent
// it by this device: its signed tip alone, naming the kept event, shows it,
// and nothing is sent.
func TestAWitnessWhoseTipComesToNameTheKeptEventIsNoLongerReported(t *testing.T) {
	h := newHolding(t, 2)
	h.witnessTakes(h.first[0], h.first[1], h.another(2))
	witnesses := []string{h.wkey}
	if h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness holding another event at the last place was taken to hold the log")
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 1 {
		t.Fatalf("the witness was not recorded as holding another event: %+v", found)
	}
	if _, err := h.w.Store.(*SQLiteStore).db.Exec(`DELETE FROM witness_kel_events WHERE signer_aid = ? AND sequence_num >= 2`, h.id.prefix); err != nil {
		t.Fatal(err)
	}
	h.witnessTakes(h.first[2])
	sent := h.posts
	if !h.sender.BringUpToDate(context.Background(), h.id.prefix, h.first, witnesses, 1) {
		t.Fatal("a witness whose tip names the kept log's last event does not hold the log")
	}
	if h.posts != sent {
		t.Fatalf("sent %d events to a witness whose tip is the kept log's", h.posts-sent)
	}
	if found := h.sender.HeldOtherwiseBy(h.id.prefix); len(found) != 0 {
		t.Fatalf("still recorded as holding another event: %+v", found)
	}
}

// What a witness was shown to hold counts for a log only where the log has
// that very event: the same place with another digest is not holding it.
func TestWhatAWitnessWasShownToHoldIsMatchedByDigest(t *testing.T) {
	s, _ := testService(t)
	s.heldNow("EAid", "BKey", 2, "EOther")
	if got := s.heldTo("EAid", "BKey", map[int]string{0: "E0", 1: "E1", 2: "E2"}); got != -1 {
		t.Fatalf("a witness holding another event at place 2 is taken to hold the log to %d", got)
	}
	s.confirm("EAid", "BKey", 2, "E2")
	if got := s.heldTo("EAid", "BKey", map[int]string{0: "E0", 1: "E1", 2: "E2"}); got != 2 {
		t.Fatalf("a witness's receipt for the event at place 2 shows it holds the log to %d", got)
	}
}

// A witness's refusal of an event whose place is taken is told from any
// other refusal by the answer's own code, over the wire and in process.
func TestARefusalForATakenPlaceIsToldFromAnyOther(t *testing.T) {
	taken := &witnessRefusal{status: http.StatusConflict, body: `{"error":"duplicate_sequence","details":"event already stored"}`}
	if !errors.Is(taken, ErrPlaceTaken) {
		t.Fatal("a 409 duplicate_sequence is not read as a place taken")
	}
	for _, other := range []*witnessRefusal{
		{status: http.StatusConflict, body: `{"error":"sequence_gap","details":"sequence must be last_stored+1"}`},
		{status: http.StatusBadRequest, body: `{"error":"rejected","details":"duplicate_sequence: held without a receipt"}`},
		{status: http.StatusForbidden, body: `{"error":"not_witnessing"}`},
		{status: http.StatusConflict, body: `duplicate_sequence`},
	} {
		if errors.Is(other, ErrPlaceTaken) {
			t.Fatalf("read as a place taken: %d %s", other.status, other.body)
		}
	}
	if !errors.Is(errPlaceTaken, ErrPlaceTaken) {
		t.Fatal("the witness's own refusal, in process, is not a place taken")
	}
}
