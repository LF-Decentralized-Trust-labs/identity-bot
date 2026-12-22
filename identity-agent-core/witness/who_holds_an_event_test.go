package witness

import (
	"slices"
	"testing"

	"identity-agent-core/store"
)

// A witness holds an event where it was last shown to hold the log there or
// past it, by the log's own digest. One last shown to hold less, or another
// event, does not, and the witnesses asked about are those the log named at the
// event's own place.
func TestWhoHoldsAnEventIsReadFromWhatEachWitnessLastShowed(t *testing.T) {
	aid := "EHeld"
	events := signedEventsOf(
		inceptionOf(aid, []string{"BA", "BB", "BC"}, 2),
		interactionOf(aid, 1),
		rotationOf(aid, 2, []string{"BC"}, []string{"BD"}, 2),
		interactionOf(aid, 3),
	)
	kept, _ := keptPlaces(events)
	s := &Service{Contacts: &memContacts{}}
	s.heldNow(aid, "BA", 3, kept[3])             // the whole log
	s.heldNow(aid, "BB", 1, "EAnotherEventHere") // another event at the place
	s.heldNow(aid, "BC", 2, kept[2])             // to the rotation that cut it
	s.heldNow(aid, "BD", 0, kept[0])             // less

	got := s.HoldersOf(aid, events, []int{1, 3, 9})
	if h := got[1]; !slices.Equal(h.Named, []string{"BA", "BB", "BC"}) || h.Threshold != 2 || !slices.Equal(h.Holding, []string{"BA", "BC"}) {
		t.Fatalf("at 1: %+v", h)
	}
	if h := got[3]; !slices.Equal(h.Named, []string{"BA", "BB", "BD"}) || !slices.Equal(h.Holding, []string{"BA"}) {
		t.Fatalf("at 3: %+v", h)
	}
	if _, ok := got[9]; ok {
		t.Fatal("a place the log does not reach was answered for")
	}
}

// After a start nothing has been shown yet, and a witness is counted by its
// verified receipt for the event itself, until it shows what it holds.
func TestWhoHoldsAnEventIsReadFromItsReceiptsAfterAStart(t *testing.T) {
	aid := "EHeld"
	w := witnessesOf(2)
	events := signedEventsOf(inceptionOf(aid, w.keys, 1))
	kept, _ := keptPlaces(events)
	mc := &memContacts{}
	_ = mc.SaveWitnessReceipt(store.WitnessReceiptRecord{EventSAID: kept[0], WitnessAID: w.keys[0], CesrSignature: w.receipt(w.keys[0], kept[0])})
	_ = mc.SaveWitnessReceipt(store.WitnessReceiptRecord{EventSAID: kept[0], WitnessAID: w.keys[1], CesrSignature: "0Bnotasignature"})
	s := &Service{Contacts: mc}
	if h := s.HoldersOf(aid, events, []int{0})[0]; !slices.Equal(h.Holding, w.keys[:1]) {
		t.Fatalf("held by %v, want only %s, whose receipt verifies", h.Holding, w.keys[0])
	}
	s.heldNow(aid, w.keys[0], -1, "")
	if h := s.HoldersOf(aid, events, []int{0})[0]; len(h.Holding) != 0 {
		t.Fatalf("a witness that has since shown it holds nothing is counted: %v", h.Holding)
	}
}
