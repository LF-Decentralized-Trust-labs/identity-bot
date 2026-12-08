package server

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/witness"
)

// The restore route abandons an earlier rotation by the rule every route
// that abandons uses (noLaterEstablishmentWitnessed). Its own read of the
// witnessed log goes first and succeeds; where the witnesses then do not
// answer the abandon's own read, the earlier rotation is not abandoned and
// the recovery rotation is not signed. Fails with the restore route's call to
// that rule switched off: the rotation is then signed and the earlier one
// recorded as abandoned.
func TestARestoresRotationAbandonsNothingTheWitnessesDoNotShow(t *testing.T) {
	w := aCheckOfABackup(t)
	id := w.aRestoreAwaitingItsOwner(t)
	held, err := keri.ParseEvent(w.heldRotation(t, id))
	if err != nil {
		t.Fatal(err)
	}
	from := theNewestEstablishmentEventOf(t, w.machine, w.aid)
	earlier := &keri.Event{Identifier: held.Identifier, SN: held.SN, PriorSAID: held.PriorSAID, SAID: "E" + strings.Repeat("Q", 43)}
	if _, err := w.owner.keepTheRotationSigned(w.ownerAID, earlier, from, anOwnersSignaturePlace{Generation: 1, Index: 1}, false); err != nil {
		t.Fatal(err)
	}
	approved := w.whatTheDeviceApproved(t, id)
	theBoundIs(t, 0)

	// Every witness the pool names is reached through a door that counts the
	// reads of the organisation's key state and, once closed, answers nothing
	// about the organisation.
	var reads, allowed atomic.Int32
	allowed.Store(-1)
	var pool []witness.BootstrapWitness
	for _, b := range witness.BootstrapWitnesses() {
		target, _ := url.Parse(b.URL)
		proxy := httputil.NewSingleHostReverseProxy(target)
		door := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if strings.HasPrefix(req.URL.Path, "/witness/") && strings.Contains(req.URL.Path, w.aid) {
				if strings.HasPrefix(req.URL.Path, "/witness/ksn/") {
					n := reads.Add(1)
					if a := allowed.Load(); a >= 0 && n > a {
						http.Error(rw, "down", http.StatusServiceUnavailable)
						return
					}
				} else if a := allowed.Load(); a >= 0 && reads.Load() > a {
					http.Error(rw, "down", http.StatusServiceUnavailable)
					return
				}
			}
			proxy.ServeHTTP(rw, req)
		}))
		t.Cleanup(door.Close)
		b.URL = door.URL
		pool = append(pool, b)
	}
	withThePool(t, pool...)

	// Without the confirmation the route reads the witnessed log and stops
	// at the earlier rotation: that is how many reads come before the
	// abandon's own.
	if _, ok := w.owner.signTheRestoresRotation(approved, false).(*anotherRotationSigned); !ok {
		t.Fatal("without the confirmation the recovery rotation was not refused as another rotation signed")
	}
	before := reads.Load()
	if before == 0 {
		t.Fatal("the restore route read no witness")
	}
	reads.Store(0)
	allowed.Store(before)

	err = w.owner.signTheRestoresRotation(approved, true)
	if err == nil || !strings.Contains(err.Error(), "too few") {
		t.Fatalf("with no witness answering the abandon's read, the recovery rotation was answered %v, want refused as too few", err)
	}
	if signed, err := w.owner.DataStore.RotationSigned(held.Identifier, earlier.SAID, w.ownerAID); err != nil || signed == nil || signed.Abandoned {
		t.Fatalf("the earlier rotation was abandoned: %+v %v", signed, err)
	}

	// Answering again, the same request abandons it.
	allowed.Store(-1)
	if err := w.owner.signTheRestoresRotation(approved, true); err != nil {
		t.Fatalf("with the witnesses answering, the recovery rotation was not signed: %v", err)
	}
}
