package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A rotation that cuts a witness goes to that witness too, so the log it holds
// ends at the rotation and not before it. Nothing after the rotation goes to
// it: it no longer witnesses the identity.

// rotatesToCarol has second rotate the identity from w's witness to carol and
// add an interaction after it, then sends the log.
func rotatesToCarol(t *testing.T, w *witnessedOwnLog, second *CoreServer, carol *peerAgent) {
	t.Helper()
	keys, err := second.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	rot, err := second.KeriDriver.Rotate(drivers.RotationRequest{Name: w.aid, NewPublicKey: keys.Current, NewNextPublicKey: keys.Next,
		CutWitnesses: []string{w.peer.witnessKey}, AddWitnesses: []string{carol.witnessKey}, Toad: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.recordOwnRotation(rot); err != nil {
		t.Fatal(err)
	}
	second.DataStore.SaveContact(store.ContactRecord{AID: "ECarol", OobiURL: carol.base, Status: "accepted"})
	second.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: "ECarol", WitnessKey: carol.witnessKey})
	anchorsTheRemoval(t, second)
	second.witnessOwnLog()
}

func carolHolds(carol *peerAgent, aid string) int {
	ev, _ := carol.svc.Store.GetKelEvents(aid)
	return len(ev)
}

func TestAWitnessARotationCutsHoldsThatRotationAndNothingAfterIt(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	carol := startPeer(t, "carol")
	carol.willWitnessFor(t, w.aid)
	second := w.aSecondCopy(t)
	rotatesToCarol(t, w, second, carol)
	afterAPass(t, "the witness the rotation adds holds the log", func() bool { return carolHolds(carol, w.aid) == 3 })

	afterAPass(t, "the witness the rotation cuts holds the rotation", func() bool {
		return len(w.witnessHolds()) >= 2
	})
	kept, _ := second.DataStore.GetEvents(w.aid)
	held := w.witnessHolds()
	if len(held) != 2 {
		t.Fatalf("the cut witness holds %d events; it should hold the inception and the rotation that cut it, and nothing after", len(held))
	}
	if id, _ := drivers.EventIDOfRawB64(kept[1].RawBytesB64); held[1] != id {
		t.Fatalf("the cut witness holds %s at 1, not the rotation %s", held[1], id)
	}
	// The next passes read from its tip that it holds the rotation, and send
	// it nothing more.
	for i := range 2 {
		anchorsTheRemoval(t, second)
		second.witnessOwnLog()
		afterAPass(t, "a pass", func() bool { return carolHolds(carol, w.aid) == 4+i })
	}
	afterAPass(t, "the witness the rotation adds holds the later events", func() bool { return carolHolds(carol, w.aid) == 5 })
	if n := len(w.witnessHolds()); n != 2 {
		t.Fatalf("after more passes the cut witness holds %d events, not 2", n)
	}
}

// An earlier copy of the volume whose log names only a witness a later
// rotation cut learns of that rotation from it.
func TestAnEarlierCopyLearnsOfARotationFromTheWitnessItCut(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	carol := startPeer(t, "carol")
	carol.willWitnessFor(t, w.aid)
	second := w.aSecondCopy(t)
	listsTheLaptop(t, w.s)
	rotatesToCarol(t, w, second, carol)
	afterAPass(t, "the witness the rotation adds holds the log", func() bool { return carolHolds(carol, w.aid) == 3 })
	// Given the time a pass takes to reach it, and judged whatever it holds.
	for deadline := time.Now().Add(10 * time.Second); len(w.witnessHolds()) < 2 && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}

	if err := w.s.theLogKeptHereIsLevel(); err == nil {
		t.Fatal("the earlier copy was taken to hold the whole log, though the witness it names holds a rotation it does not")
	}
}

// A cut witness that does not answer holds up none of what the witnesses the
// log designates are sent.
func TestACutWitnessThatDoesNotAnswerHoldsUpNoneOfTheOthers(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	carol := startPeer(t, "carol")
	carol.willWitnessFor(t, w.aid)
	hung := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		select {
		case <-hung:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(hung); silent.Close() })
	second := w.aSecondCopy(t)
	// Where second reaches the witness it is about to cut, nothing answers.
	second.DataStore.SaveContact(store.ContactRecord{AID: "EWitnessPeer", OobiURL: silent.URL, Status: "accepted"})

	began := time.Now()
	rotatesToCarol(t, w, second, carol)
	afterAPass(t, "the witness the rotation adds holds the log", func() bool { return carolHolds(carol, w.aid) == 3 })
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("the witness the log designates held the log only after %s", took)
	}
}
