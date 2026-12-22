package server

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"reflect"
	"strings"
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

// aRotationThatCutsAWitnessNobodyHereCanFind has second reach its witness, lose
// its address by lose, start again, and rotate from it to carol.
func aRotationThatCutsAWitnessNobodyHereCanFind(t *testing.T, w *witnessedOwnLog, lose func(second *CoreServer, carol *peerAgent)) *CoreServer {
	t.Helper()
	w.witnessHoldsTheInception(t)
	carol := startPeer(t, "carol")
	carol.willWitnessFor(t, w.aid)
	second := w.aSecondCopy(t)
	second.witnessOwnLog()
	afterAPass(t, "the device that rotates has reached the witness", func() bool {
		return second.WitnessService.HoldsThreshold(w.aid, second.signedEventsOf(w.aid), []string{w.peer.witnessKey}, 1)
	})
	lose(second, carol)
	// What a run knows is gone too: only what is kept is left.
	second.witnessing.sendMu.Lock()
	second.WitnessService = aWitnessServiceFor(t, second)
	w.wired(t, second)
	second.witnessing.sendMu.Unlock()
	rotatesToCarol(t, w, second, carol)
	afterAPass(t, "the witness the rotation adds holds the log", func() bool { return carolHolds(carol, w.aid) == 3 })
	return second
}

// A witness is told of the rotation that cuts it where the device that rotates
// no longer has an address for it, whether its contact was removed or the
// registry of witness operators stopped listing it: it is told at the address
// kept from when it was named. Another copy of the log that still asks it then learns that the
// log has moved on.
func TestAWitnessIsToldOfTheRotationThatCutsItWhereItsAddressIsNoLongerKnown(t *testing.T) {
	for name, test := range map[string]struct {
		before func(t *testing.T, w *witnessedOwnLog)
		lose   func(t *testing.T, w *witnessedOwnLog, second *CoreServer, carol *peerAgent)
	}{
		"its contact was removed": {
			before: func(*testing.T, *witnessedOwnLog) {},
			lose: func(t *testing.T, w *witnessedOwnLog, second *CoreServer, _ *peerAgent) {
				if err := second.DataStore.DeleteContact("EWitnessPeer"); err != nil {
					t.Fatal(err)
				}
			},
		},
		"the registry stopped listing it": {
			before: func(t *testing.T, w *witnessedOwnLog) {
				t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
				pointThePoolAt(t, map[*peerAgent]string{w.peer: frontOf(t, w.peer).url})
			},
			lose: func(t *testing.T, w *witnessedOwnLog, second *CoreServer, carol *peerAgent) {
				if err := second.DataStore.DeleteContact("EWitnessPeer"); err != nil {
					t.Fatal(err)
				}
				pointThePoolAt(t, map[*peerAgent]string{})
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := aWitnessedOwnLog(t)
			listsTheLaptop(t, w.s)
			test.before(t, w)
			second := aRotationThatCutsAWitnessNobodyHereCanFind(t, w, func(second *CoreServer, carol *peerAgent) {
				test.lose(t, w, second, carol)
				for _, known := range second.WitnessService.KnownAddresses() {
					if known.WitnessKey == w.peer.witnessKey {
						t.Fatal("the device that rotates still has an address for the witness, so this proves nothing")
					}
				}
			})
			afterAPass(t, "the witness the rotation cuts holds the rotation", func() bool {
				second.witnessOwnLog()
				return len(w.witnessHolds()) >= 2
			})
			if n := len(w.witnessHolds()); n != 2 {
				t.Fatalf("the cut witness holds %d events, want the inception and the rotation that cut it", n)
			}
			w.s.DataStore.SaveContact(store.ContactRecord{AID: "EWitnessPeer", OobiURL: w.peer.base, Status: "accepted"})
			if err := w.s.theLogKeptHereIsLevel(); err == nil {
				t.Fatal("another copy, asking the witness that was cut, was taken to hold the whole log")
			}

			// Once it is known to hold the rotation its address is forgotten.
			meta := func() string {
				v, err := second.WitnessService.Store.GetConfig("witness_address:" + w.aid + "|" + w.peer.witnessKey)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			afterAPass(t, "the cut witness's address is forgotten", func() bool {
				second.witnessOwnLog()
				return strings.Contains(meta(), "told") && !strings.Contains(meta(), "url")
			})
		})
	}
}

// A witness the log still names is not sent anything at an address the owner
// removed: the kept one is only for telling a witness it was cut.
func TestAWitnessStillNamedIsNotSentAnythingWhereItsContactWasRemoved(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	if err := w.s.DataStore.DeleteContact("EWitnessPeer"); err != nil {
		t.Fatal(err)
	}
	anchorsTheRemoval(t, w.s)
	if events, held := w.s.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1); held || len(events) != 2 {
		t.Fatalf("the log of %d events is held: %v", len(events), held)
	}
	if n := len(w.witnessHolds()); n != 1 {
		t.Fatalf("the witness whose contact was removed was sent the log and holds %d events", n)
	}
}

// A witness is told it was cut wherever it can still be reached of the places
// it was known at, not only at the first: an address known now is somebody's
// word for it, and one it answered from may be one it has left.
func TestAWitnessIsToldItWasCutAtWhicheverOfItsAddressesStillReachesIt(t *testing.T) {
	const nobody = "http://127.0.0.1:1"
	knownAt := func(t *testing.T, second *CoreServer, contact, url, key string) {
		t.Helper()
		if err := second.DataStore.SaveContact(store.ContactRecord{AID: contact, OobiURL: url, Status: "accepted"}); err != nil {
			t.Fatal(err)
		}
		if err := second.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: contact, WitnessKey: key}); err != nil {
			t.Fatal(err)
		}
	}
	gone := func(t *testing.T, second *CoreServer) {
		t.Helper()
		if err := second.DataStore.DeleteContact("EWitnessPeer"); err != nil {
			t.Fatal(err)
		}
	}
	for name, lose := range map[string]func(t *testing.T, w *witnessedOwnLog, second *CoreServer, first *aWitnessThatMayStopTakingEvents){
		"another contact claims its key, where nobody answers": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, _ *aWitnessThatMayStopTakingEvents) {
			gone(t, second)
			knownAt(t, second, "EAnother", nobody, w.peer.witnessKey)
		},
		"two other addresses take the request and never answer": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, _ *aWitnessThatMayStopTakingEvents) {
			// Either alone would leave time for the next; both would take all
			// of it, on every pass, were it not divided.
			silent := func() string {
				end := make(chan struct{})
				srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
					select {
					case <-end:
					case <-r.Context().Done():
					}
				}))
				t.Cleanup(func() { close(end); srv.Close() })
				return srv.URL
			}
			knownAt(t, second, "EWitnessPeer", silent(), w.peer.witnessKey)
			second.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1)
			gone(t, second)
			knownAt(t, second, "EAnother", silent(), w.peer.witnessKey)
		},
		"another contact claims its key and gives no address": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, _ *aWitnessThatMayStopTakingEvents) {
			gone(t, second)
			knownAt(t, second, "EAnother", "", w.peer.witnessKey)
		},
		"the registry listed it, and a contact claims its key at the same address": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, first *aWitnessThatMayStopTakingEvents) {
			// An operator serves at the root, and not at a contact's path, so
			// what the contact names is another place at the same URL.
			t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
			to, _ := url.Parse(first.url)
			proxy := httputil.NewSingleHostReverseProxy(to)
			operator := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api/") {
					http.NotFound(rw, r)
					return
				}
				proxy.ServeHTTP(rw, r)
			}))
			t.Cleanup(operator.Close)
			gone(t, second)
			pointThePoolAt(t, map[*peerAgent]string{w.peer: operator.URL})
			anchorsTheRemoval(t, second)
			second.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1)
			pointThePoolAt(t, map[*peerAgent]string{})
			knownAt(t, second, "EAnother", operator.URL, w.peer.witnessKey)
		},
		"it moved after it last answered": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, first *aWitnessThatMayStopTakingEvents) {
			knownAt(t, second, "EWitnessPeer", w.peer.base, w.peer.witnessKey)
			second.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1)
			first.closed.Store(true)
			gone(t, second)
		},
		"its contact was changed to a wrong address": func(t *testing.T, w *witnessedOwnLog, second *CoreServer, _ *aWitnessThatMayStopTakingEvents) {
			knownAt(t, second, "EWitnessPeer", nobody, w.peer.witnessKey)
			second.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1)
			gone(t, second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := aWitnessedOwnLog(t)
			w.witnessHoldsTheInception(t)
			carol := startPeer(t, "carol")
			carol.willWitnessFor(t, w.aid)
			second := w.aSecondCopy(t)
			first := frontOf(t, w.peer)
			knownAt(t, second, "EWitnessPeer", first.url, w.peer.witnessKey)
			second.witnessOwnLog()
			afterAPass(t, "the device that rotates has reached the witness", func() bool {
				return second.WitnessService.HoldsThreshold(w.aid, second.signedEventsOf(w.aid), []string{w.peer.witnessKey}, 1)
			})
			lose(t, w, second, first)
			rotatesToCarol(t, w, second, carol)
			afterAPass(t, "the witness the rotation cuts holds the rotation", func() bool {
				second.witnessOwnLog()
				kept, _ := second.DataStore.GetEvents(w.aid)
				// All but the interaction after the rotation.
				return len(w.witnessHolds()) == len(kept)-1
			})
		})
	}
}

// A rotation that cuts the last witness and names no other is sent to it like
// any other.
func TestTheLastWitnessIsToldOfTheRotationThatLeavesTheLogWithNone(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	second := w.aSecondCopy(t)
	keys, err := second.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	rot, err := second.KeriDriver.Rotate(drivers.RotationRequest{Name: w.aid, NewPublicKey: keys.Current, NewNextPublicKey: keys.Next,
		CutWitnesses: []string{w.peer.witnessKey}, Toad: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := second.recordOwnRotation(rot); err != nil {
		t.Fatal(err)
	}
	anchorsTheRemoval(t, second)
	afterAPass(t, "the last witness holds the rotation that cut it", func() bool {
		second.witnessOwnLog()
		return len(w.witnessHolds()) == 2
	})
	afterAPass(t, "it is known to have been told", func() bool {
		second.witnessOwnLog()
		return !second.WitnessService.CutWitnessesToTell(w.aid, second.signedEventsOf(w.aid))
	})
	second.WitnessService = aWitnessServiceFor(t, second)
	if second.WitnessService.CutWitnessesToTell(w.aid, second.signedEventsOf(w.aid)) {
		t.Fatal("after a start the witness is to be told again, though it was told before")
	}
	if n := len(w.witnessHolds()); n != 2 {
		t.Fatalf("the last witness holds %d events, want the inception and the rotation that cut it", n)
	}

	// A job that still names the witness is dropped, and one due to send a record
	// identity is not.
	for _, test := range []struct{ was, want witnessJob }{
		{witnessJob{owner: w.aid, witnesses: []string{w.peer.witnessKey}, toad: 1}, witnessJob{}},
		{witnessJob{owner: w.aid, record: "ERecord", witnesses: []string{"BOfTheRecord"}, toad: 1},
			witnessJob{owner: w.aid, record: "ERecord", witnesses: []string{"BOfTheRecord"}, toad: 1}},
	} {
		second.witnessing.witnessMu.Lock()
		second.witnessing.witnessJobs = map[string]witnessJob{w.aid: test.was}
		second.witnessing.witnessMu.Unlock()
		second.tellTheLastWitnessesCut(w.aid)
		second.witnessing.witnessMu.Lock()
		got := second.witnessing.witnessJobs[w.aid]
		second.witnessing.witnessMu.Unlock()
		if !reflect.DeepEqual(got, test.want) {
			t.Fatalf("the job %+v became %+v, want %+v", test.was, got, test.want)
		}
	}
}

// An address known here for a witness that never answered is replaced by the
// one the owner corrects it to.
func TestAnAddressThatNeverReachedAWitnessIsReplacedByTheOneCorrectedTo(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	second := w.aSecondCopy(t)
	const key = "BNeverReached"
	if err := second.WitnessService.Store.SaveContactMeta(witness.ContactMeta{ContactAID: "ENever", WitnessKey: key}); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"http://127.0.0.1:1", "http://127.0.0.1:2"} {
		if err := second.DataStore.SaveContact(store.ContactRecord{AID: "ENever", OobiURL: at, Status: "accepted"}); err != nil {
			t.Fatal(err)
		}
		second.sendLogToWitnesses(t.Context(), w.aid, []string{key}, 1)
		if kept, err := second.WitnessService.Store.GetConfig("witness_address:" + w.aid + "|" + key); err != nil || !strings.Contains(kept, at) || strings.Contains(kept, "answered") {
			t.Fatalf("known at %s, what is kept is %s (%v)", at, kept, err)
		}
	}
}

// The witness of a record identity is sent the identity's log for the approval
// in it, though the log has cut that witness. That keeps no address of it again
// once it was told.
func TestAWitnessCutAndToldHasNoAddressKeptForItWhereTheRecordStillNamesIt(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessHoldsTheInception(t)
	carol := startPeer(t, "carol")
	carol.willWitnessFor(t, w.aid)
	second := w.aSecondCopy(t)
	rotatesToCarol(t, w, second, carol)
	kept := func() string {
		v, err := second.WitnessService.Store.GetConfig("witness_address:" + w.aid + "|" + w.peer.witnessKey)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	afterAPass(t, "the witness is known to have been told", func() bool {
		second.witnessOwnLog()
		return strings.Contains(kept(), "told")
	})
	second.sendLogToWitnesses(t.Context(), w.aid, []string{w.peer.witnessKey}, 1)
	if v := kept(); strings.Contains(v, "url") {
		t.Fatalf("an address is kept again: %s", v)
	}
}
