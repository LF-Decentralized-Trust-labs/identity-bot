package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// ownerLogWitness is a real witness, another Identity Agent's witness service
// reached over HTTP, that the owner identities minted in a test name: it is
// the bootstrap witness a pairwise identity designates. It can be taken down,
// and answers nothing while it is.
type ownerLogWitness struct {
	peer *peerAgent
	down atomic.Bool
	// tipsAskedWhileDown counts reads of a tip refused while down.
	tipsAskedWhileDown atomic.Int32
}

func anOwnerLogWitness(t *testing.T) *ownerLogWitness {
	t.Helper()
	w := &ownerLogWitness{peer: startPeer(t, "witness")}
	// It keeps the address records it is sent, as a witness does.
	w.peer.core.DataStore = w.peer.store
	r := chi.NewRouter()
	w.peer.core.mountWitnessRoutes(r)
	r.Get("/health", func(rw http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(rw).Encode(map[string]any{"service_aid": w.peer.witnessKey})
	})
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if w.down.Load() {
			if strings.HasSuffix(req.URL.Path, "/tip") {
				w.tipsAskedWhileDown.Add(1)
			}
			http.Error(rw, "down", http.StatusServiceUnavailable)
			return
		}
		// It agrees to witness an identifier the first time it is sent its
		// founding, as a witness an owner identity names must: an owner
		// identity is kept only once its witness has receipted the founding.
		if req.Method == http.MethodPost && req.URL.Path == "/witness/event" {
			body, _ := io.ReadAll(req.Body)
			var ev struct {
				AID string `json:"aid"`
			}
			if json.Unmarshal(body, &ev) == nil && ev.AID != "" && len(w.holds(t, ev.AID)) == 0 {
				w.peer.willWitnessFor(t, ev.AID)
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		r.ServeHTTP(rw, req)
	}))
	t.Cleanup(srv.Close)
	pool := []witness.BootstrapWitness{{AID: w.peer.witnessKey, WitnessKey: w.peer.witnessKey, URL: srv.URL,
		Operator: "tests", Default: true}}
	prior := witness.BootstrapWitnesses
	witness.BootstrapWitnesses = func() []witness.BootstrapWitness { return pool }
	t.Cleanup(func() { witness.BootstrapWitnesses = prior })
	return w
}

// holds is the digests of owner's log as the witness holds it.
func (w *ownerLogWitness) holds(t *testing.T, owner string) []string {
	t.Helper()
	events, err := w.peer.svc.Store.GetKelEvents(owner)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.EventSAID)
	}
	return out
}

// afterAPass waits for what a pass of the witnessing worker brings about,
// allowing for a slow machine running many tests at once.
func afterAPass(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("not within 30s: %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// dueNow waits until a pass has found owner's log not held, then makes it
// due again at once, as the gap passing would. It changes that one try, under
// the lock the worker reads it under, and nothing the worker shares.
func dueNow(t *testing.T, s *CoreServer, owner string) {
	t.Helper()
	afterAPass(t, "a pass found the log not held", func() bool {
		s.witnessing.witnessMu.Lock()
		defer s.witnessing.witnessMu.Unlock()
		return s.witnessing.ownerLogTries[owner].attempts > 0
	})
	s.witnessing.witnessMu.Lock()
	defer s.witnessing.witnessMu.Unlock()
	try := s.witnessing.ownerLogTries[owner]
	try.notBefore = time.Time{}
	s.witnessing.ownerLogTries[owner] = try
}

// hasOwnerLogJob says whether any owner identity's log has a job with s's
// witnessing worker.
func hasOwnerLogJob(s *CoreServer) bool { return len(s.ownerLogJobs()) > 0 }

// goesDown takes the witness down and starts counting the tips asked of it.
func (w *ownerLogWitness) goesDown() {
	w.tipsAskedWhileDown.Store(0)
	w.down.Store(true)
}

// askedWhileDown waits until the witness has been asked for its tip n times
// since it went down: the writer's own check asks once, and a pass of the
// witnessing worker once more. Waiting for the pass means taking the witness
// up again cannot be mistaken for that pass succeeding.
func (w *ownerLogWitness) askedWhileDown(t *testing.T, n int32) {
	t.Helper()
	afterAPass(t, "the witness was asked while it was down", func() bool {
		return w.tipsAskedWhileDown.Load() >= n
	})
}

// holdsTheFounding has the witness take the owner identity's founding.
func (w *ownerLogWitness) holdsTheFounding(t *testing.T, s *CoreServer, owner string) {
	t.Helper()
	if err := s.ownerLogWitnesses().await(owner, 0); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the founding", func() bool { return len(w.holds(t, owner)) == 1 })
	// The pass ends its job once it has asked the witness's tip, so no pass
	// is still asking when a test takes the witness down.
	afterAPass(t, "the founding's job ends", func() bool { return !hasOwnerLogJob(s) })
}

// aWitnessedOwner is a running-shaped core, with no stand-in for the owner
// identity's witnesses, and an owner identity it minted naming w, which w
// has agreed to witness.
func aWitnessedOwner(t *testing.T, w *ownerLogWitness) (*CoreServer, string) {
	t.Helper()
	s := adoptingOwner(t)
	s.WitnessService = aWitnessServiceFor(t, s)
	owner := mintedOwnerOf(t, s, machineKindIndividual)
	events, _ := s.DataStore.GetEvents(owner)
	raw, _ := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	var icp struct {
		B []string `json:"b"`
	}
	json.Unmarshal(raw, &icp)
	if len(icp.B) != 1 || icp.B[0] != w.peer.witnessKey {
		t.Fatalf("the owner identity names %v, not the witness", icp.B)
	}
	w.peer.willWitnessFor(t, owner)
	return s, owner
}

func standingOf(t *testing.T, s *CoreServer, owner string) ownerLogStanding {
	t.Helper()
	got, err := s.ownerLogStandingOf(owner)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// A running core anchors where the owner identity's witness holds the kept
// log, and the anchor reaches the witness, after which the log is confirmed.
func TestAnOwnerLogIsAnchoredWhereItsWitnessAgreesAndTheAnchorReachesIt(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.holdsTheFounding(t, s, owner)

	ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil || !ev.Written || ev.SN != 1 {
		t.Fatalf("not anchored: %+v, %v", ev, err)
	}
	afterAPass(t, "the witness holds the anchor", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == ev.SAID
	})
	if got := standingOf(t, s, owner); got != ownerLogConfirmed {
		t.Fatalf("the log the witness holds whole is %s", got)
	}
}

// With its witness silent the device anchors on its own kept log (ADR-087
// decision 12). The log is anchored, not confirmed, until the witness holds
// it; the event reaches the witness on a later tick with nothing asking for
// it again, and only then is the log confirmed.
func TestAnOwnerLogIsAnchoredWhileItsWitnessIsSilentAndReachesItOnALaterTick(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.holdsTheFounding(t, s, owner)
	w.goesDown()

	ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil || !ev.Written {
		t.Fatalf("not anchored while the witness was silent: %+v, %v", ev, err)
	}
	w.askedWhileDown(t, 2)
	if got := standingOf(t, s, owner); got != ownerLogAnchored {
		t.Fatalf("the log no witness answered for is %s", got)
	}
	// The job outlives what a tick drops: jobs of identities other than the
	// one kept here.
	s.dropJobsOfOtherIdentities("EOURS")
	if !hasOwnerLogJob(s) {
		t.Fatal("the owner log's job was dropped")
	}
	w.down.Store(false)
	if got := standingOf(t, s, owner); got != ownerLogAnchored {
		t.Fatalf("the log the witness holds only the start of is %s", got)
	}

	dueNow(t, s, owner) // the gap after the try that found the witness down
	s.witnessOwnLog()   // what every tick does
	afterAPass(t, "the witness holds the anchor", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == ev.SAID
	})
	if got := standingOf(t, s, owner); got != ownerLogConfirmed {
		t.Fatalf("the log the witness holds whole is %s", got)
	}
	afterAPass(t, "the job ends once the log is held", func() bool { return !hasOwnerLogJob(s) })
}

// An anchor made while the witness was silent reaches it after the core
// restarts, with nothing asking for it again.
func TestAnOwnerLogAnchoredWhileItsWitnessIsSilentReachesItAfterARestart(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.goesDown()
	ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)
	w.down.Store(false)

	started := restartedOver(t, s)
	afterAPass(t, "the witness holds the anchor after the restart", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == ev.SAID
	})
	if got := standingOf(t, started, owner); got != ownerLogConfirmed {
		t.Fatalf("the log the witness holds whole is %s", got)
	}
}

// A copy of the device restored from a backup older than its last anchor
// keeps a log its witness holds further. It signs nothing, reserves nothing,
// and records no duplicity: a witness merely ahead proves no second event.
func TestAnOwnerLogIsNotExtendedWhereItsWitnessHoldsItFurther(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	backup := backupOf(t, s)
	first, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the anchor", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == first.SAID
	})

	restored := restoredFrom(t, s, backup)
	_, err = restored.anchorInOwnerLog(owner, anotherMachine, 0, anotherMachine)
	if !errors.Is(err, errOwnerLogHeldOtherwise) {
		t.Fatalf("the restored copy extended a log its witness holds further: %v", err)
	}
	// The refusal says which witness, where, and the way forward.
	for _, says := range []string{w.peer.witnessKey, "sequence number 1", "so this device does not extend this owner identity's log again, and a fresh owner identity takes its place"} {
		if !strings.Contains(err.Error(), says) {
			t.Fatalf("the refusal does not say %q: %v", says, err)
		}
	}
	if res, _ := restored.DataStore.OwnerLogReservations(owner); len(res) != 0 {
		t.Fatalf("%d places were reserved", len(res))
	}
	if kept := keptOwnerLog(t, restored, owner); len(kept) != 1 {
		t.Fatalf("the restored log has %d events", len(kept))
	}
	if id, _, _ := restored.DataStore.MachineOwnerIdentity(owner); id.DuplicitousAt != nil {
		t.Fatalf("duplicity was recorded at %d on a witness that is only ahead", *id.DuplicitousAt)
	}
	if _, err := restored.ownerLogStandingOf(owner); !errors.Is(err, errOwnerLogHeldOtherwise) {
		t.Fatalf("a log its witness holds further was reported: %v", err)
	}
}

// Two copies of the device each signed an event at place 1 of the owner log,
// the first while its witness was silent, the second where the witness took
// it. The first, asked for another anchor, finds the witness holding a
// different, validly signed event at a place it keeps: two events at one
// place (ADR-075). It signs nothing, reserves nothing more, and records the
// owner identity as duplicitous at that place.
func TestAnOwnerLogWhoseWitnessHoldsAnotherEventAtAKeptPlaceIsDuplicitous(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	backup := backupOf(t, s)
	w.goesDown()
	mine, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)

	restored := restoredFrom(t, s, backup)
	w.down.Store(false)
	theirs, err := restored.anchorInOwnerLog(owner, anotherMachine, 0, anotherMachine)
	if err != nil || theirs.SN != mine.SN || theirs.SAID == mine.SAID {
		t.Fatalf("the restored copy: %+v, %v", theirs, err)
	}
	afterAPass(t, "the witness holds the restored copy's event", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == theirs.SAID
	})

	reservedBefore, _ := s.DataStore.OwnerLogReservations(owner)
	if _, err := s.anchorInOwnerLog(owner, aMachine, 1, aMachinesRotation); !errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
		t.Fatalf("the first copy extended a log its witness holds another event of: %v", err)
	}
	if res, _ := s.DataStore.OwnerLogReservations(owner); len(res) != len(reservedBefore) {
		t.Fatalf("%d places are reserved, and %d were", len(res), len(reservedBefore))
	}
	if kept := keptOwnerLog(t, s, owner); len(kept) != 2 || kept[1].RawBytesB64 == "" {
		t.Fatalf("the kept log has %d events", len(kept))
	}
	id, _, _ := s.DataStore.MachineOwnerIdentity(owner)
	if id.DuplicitousAt == nil || *id.DuplicitousAt != 1 {
		t.Fatalf("the duplicity was recorded at %v, want 1", id.DuplicitousAt)
	}
}

// An owner identity of the earlier scheme that names no witnesses is
// anchored, never confirmed (ADR-087 decision 4), and nothing is queued for
// it. No such identity is made any more (TestAnOwnerIdentityNeedsAWitness),
// but one made before is still on a device, and still anchors.
func TestAnOwnerLogNamingNoWitnessesIsAnchoredAndNeverConfirmed(t *testing.T) {
	s := adoptingOwner(t)
	s.WitnessService = aWitnessServiceFor(t, s)
	owner := anOwnerIdentityOfTheEarlierScheme(t, s)
	if designated, _, err := s.ownerLogWitnessing(owner); err != nil || len(designated) != 0 {
		t.Fatalf("the owner identity names %v (%v)", designated, err)
	}
	ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil || !ev.Written {
		t.Fatalf("an owner identity naming no witnesses was not anchored: %+v, %v", ev, err)
	}
	if got := standingOf(t, s, owner); got != ownerLogAnchored {
		t.Fatalf("a log naming no witnesses is %s", got)
	}
	if hasOwnerLogJob(s) {
		t.Fatal("a log naming no witnesses was queued for them")
	}
}

// anOwnerIdentityOfTheEarlierScheme founds, as a device did before owner
// identities were made from a draw, an owner identity at the first index of
// the earlier pool, naming no witnesses, and keeps it as that scheme did.
func anOwnerIdentityOfTheEarlierScheme(t *testing.T, s *CoreServer) string {
	t.Helper()
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := backup.DerivePairwiseSeed(root, backup.OwnerIdentityIndexBase, 0)
	next, _ := backup.DerivePairwiseSeed(root, backup.OwnerIdentityIndexBase, 1)
	pub := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	nextPub := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(next).Public().(ed25519.PublicKey))
	icp, err := s.KeriDriver.Incept(drivers.InceptionRequest{PublicKey: pub, NextPublicKey: nextPub,
		Name: "an-owner-of-the-earlier-scheme", Sign: login.FoundingSigner(seed)})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	sig, _ := login.SignString(string(raw), seed)
	body, _ := json.Marshal(icp.InceptionEvent)
	if err := s.DataStore.SaveEvent(store.EventRecord{AID: icp.AID, EventType: "icp", EventJSON: string(body),
		PublicKey: pub, RawBytesB64: icp.RawBytesB64, CesrSignature: sig}); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.RememberMachineOwnerIdentity(icp.AID, backup.OwnerIdentityIndexBase, machineKindIndividual); err != nil {
		t.Fatal(err)
	}
	return icp.AID
}

// A pass does not end an owner log's job on a witness that holds a log of
// the same length with another copy's event at its last place: the device's
// own event never reached it. The job stays, and the second validly signed
// event at that place is recorded as duplicity.
func TestAnOwnerLogJobDoesNotEndWhereAWitnessHoldsAnotherEventAtItsTip(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.holdsTheFounding(t, s, owner)
	backup := backupOf(t, s)
	w.goesDown()
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)

	restored := restoredFrom(t, s, backup)
	w.down.Store(false)
	theirs, err := restored.anchorInOwnerLog(owner, anotherMachine, 0, anotherMachine)
	if err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the restored copy's event", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == theirs.SAID
	})

	dueNow(t, s, owner)
	s.witnessOwnLog()
	afterAPass(t, "the duplicity is recorded", func() bool {
		id, _, _ := s.DataStore.MachineOwnerIdentity(owner)
		return id.DuplicitousAt != nil && *id.DuplicitousAt == 1
	})
	if !hasOwnerLogJob(s) {
		t.Fatal("the job ended on a witness holding another event at the log's last place")
	}
}

// An event kept while a pass is deciding to end the owner log's job keeps
// the job, and is sent. The test stops the pass at the moment the decision
// is made and anchors again there.
func TestAnEventKeptAsAPassEndsTheOwnerLogJobIsStillSent(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	var once sync.Once
	var second atomic.Pointer[ownerLogEvent]
	var secondErr atomic.Pointer[error]
	s.witnessing.ownerLogHooks.Store(&ownerLogHooks{beforeEnds: func(string) {
		once.Do(func() {
			ev, err := s.anchorInOwnerLog(owner, aMachine, 1, aMachinesRotation)
			second.Store(ev)
			secondErr.Store(&err)
		})
	}})
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "an event was kept as the pass ended", func() bool { return secondErr.Load() != nil })
	if err := *secondErr.Load(); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the event kept as the pass ended", func() bool {
		held := w.holds(t, owner)
		return len(held) == 3 && held[2] == second.Load().SAID
	})
	afterAPass(t, "the job ends once the whole log is held", func() bool { return !hasOwnerLogJob(s) })
}

// A witness event at a kept place that proves no second validly signed
// event there records nothing, since a record of duplicity is permanent.
//
// Three cases are refused before the judgement of two events at one place
// (drivers.JudgeAtTakenPlace) is asked: an event of another identifier, the
// device's own kept event replayed, and an event past the kept tip. Two test
// the judgement itself: a well-formed signature that is wrong for the bytes,
// and a signature by a key not in force. Each of those is shown to reach it,
// and to be judged unverified. The last case is one that is a fork.
func TestNoDuplicityIsRecordedOnAWitnessEventThatProvesNone(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	// Minted while its witness is up: an owner identity is kept only once a
	// witness holds its founding.
	other := mintedOwnerOf(t, s, machineKindIndividual)
	backup := backupOf(t, s)
	w.goesDown()
	mine, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	restored := restoredFrom(t, s, backup)
	theirs, err := restored.anchorInOwnerLog(owner, anotherMachine, 0, anotherMachine)
	if err != nil {
		t.Fatal(err)
	}
	beyond, err := restored.anchorInOwnerLog(owner, anotherMachine, 1, aMachinesRotation)
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, err := s.anchorInOwnerLog(other, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(ev *ownerLogEvent) witness.SignedEvent {
		return witness.SignedEvent{RawBytesB64: base64.StdEncoding.EncodeToString(ev.Raw),
			CesrSignature: ev.Signatures[0], Signatures: ev.Signatures}
	}
	// A signature whose bytes are decoded, changed in one byte, and encoded
	// again under the same two-character code (an indexed signature at index
	// 0): always a well-formed signature, and always a wrong one.
	code := theirs.Signatures[0][:2]
	sigBytes, err := keri.MatterRaw(code, theirs.Signatures[0], ed25519.SignatureSize)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes[10] ^= 0xff
	wrongSig, err := keri.MatterQB64(code, sigBytes)
	if err != nil {
		t.Fatal(err)
	}
	badSig := signed(theirs)
	badSig.CesrSignature, badSig.Signatures = wrongSig, []string{wrongSig}
	_, notInForce, _ := ed25519.GenerateKey(rand.Reader)
	strangerSig, err := signEventBytes(theirs.Raw, notInForce.Seed())
	if err != nil {
		t.Fatal(err)
	}
	stranger := signed(theirs)
	stranger.CesrSignature, stranger.Signatures = strangerSig, []string{strangerSig}

	designated, _, err := s.ownerLogWitnessing(owner)
	if err != nil {
		t.Fatal(err)
	}
	_, kept := keptOwnerLogMessages(t, s, owner)
	verified, err := drivers.VerifiedLogOf(owner, kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		held   witness.SignedEvent
		judged bool // reaches drivers.JudgeAtTakenPlace
	}{
		{"judged: a well-formed wrong signature", badSig, true},
		{"judged: signed by a key not in force", stranger, true},
		{"refused before the judgement: an event of another identifier", signed(elsewhere), false},
		{"refused before the judgement: the device's own kept event, replayed", signed(mine), false},
		{"refused before the judgement: an event past the kept tip", signed(beyond), false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.judged {
				raw, _ := base64.StdEncoding.DecodeString(c.held.RawBytesB64)
				message, err := drivers.SignedMessageAsSent(raw, c.held.Signatures)
				if err != nil {
					t.Fatalf("the case does not reach the judgement: %v", err)
				}
				ev, err := keri.ParseEvent(message)
				if err != nil || ev.Identifier != owner || ev.SN != 1 {
					t.Fatalf("the case does not reach the judgement: %v", err)
				}
				if found, _ := drivers.JudgeAtTakenPlace(verified, kept, ev, message); found != drivers.TakenUnverified {
					t.Fatalf("the judgement found %v, not an unverified event", found)
				}
			}
			s.WitnessService.FetchEvent = func(context.Context, string) (witness.SignedEvent, error) { return c.held, nil }
			err := s.ownerLogHeldOtherwise(owner, designated, 1, "a witness holds it otherwise")
			if !errors.Is(err, errOwnerLogHeldOtherwise) || errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
				t.Fatalf("refused with %v", err)
			}
			if id, _, _ := s.DataStore.MachineOwnerIdentity(owner); id.DuplicitousAt != nil {
				t.Fatalf("duplicity recorded at %d", *id.DuplicitousAt)
			}
		})
	}

	s.WitnessService.FetchEvent = func(context.Context, string) (witness.SignedEvent, error) { return signed(theirs), nil }
	if err := s.ownerLogHeldOtherwise(owner, designated, 1, "a witness holds it otherwise"); !errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
		t.Fatalf("a validly signed second event was not taken for duplicity: %v", err)
	}
}

// lockedBuffer is log output a test reads while other goroutines write it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) count(s string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Count(b.buf.String(), s)
}

// An owner log its witness never takes is not asked about on every tick: a
// try waits a gap that grows, the job is kept, and why it is not held is
// logged once while it stays the same.
func TestAnOwnerLogNotYetHeldIsTriedWithAGrowingGapAndLoggedOnce(t *testing.T) {
	logged := &lockedBuffer{}
	log.SetOutput(logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.goesDown()
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	try := func() ownerLogTry {
		s.witnessing.witnessMu.Lock()
		defer s.witnessing.witnessMu.Unlock()
		return s.witnessing.ownerLogTries[owner]
	}
	afterAPass(t, "a pass found the log not held", func() bool { return try().attempts == 1 })
	s.witnessing.witnessMu.Lock()
	job := s.witnessing.witnessJobs[owner]
	s.witnessing.witnessMu.Unlock()
	if !job.ownerLog {
		t.Fatal("the job was not kept")
	}

	asked := w.tipsAskedWhileDown.Load()
	s.passOwnerLog(context.Background(), job)
	s.passOwnerLog(context.Background(), job)
	if got := w.tipsAskedWhileDown.Load(); got != asked || try().attempts != 1 {
		t.Fatalf("passes within the gap asked the witness %d more times, %d tries", got-asked, try().attempts)
	}

	dueNow(t, s, owner)
	s.passOwnerLog(context.Background(), job)
	if w.tipsAskedWhileDown.Load() == asked || try().attempts != 2 {
		t.Fatal("a pass after the gap did not try again")
	}
	if gap := try().notBefore.Sub(witnessClock()); gap <= ownerLogWait(1) {
		t.Fatalf("the gap after two tries is %s, no longer than after one", gap)
	}
	if n := logged.count("do not yet hold its key log whole"); n != 1 {
		t.Fatalf("the same reason was logged %d times", n)
	}
}

// The reservation and the signer each refuse an owner identity recorded as
// duplicitous after the writer's first check: marked before the reservation,
// nothing is reserved; marked after it, nothing is signed. This proves those
// two guards; that the worker records a duplicity only under the writer's
// lock is TestTheWorkerRecordsADuplicityOnlyUnderTheWritersLock.
func TestTheReservationAndTheSignerRefuseAnOwnerIdentityMarkedDuplicitousMidAnchor(t *testing.T) {
	for _, at := range []ownerLogStep{ownerLogBeforeReserving, ownerLogReserved} {
		t.Run(string(at), func(t *testing.T) {
			s := adoptingOwner(t)
			owner := mintedOwnerOf(t, s, machineKindIndividual)
			s.ownerLog.stopAt = func(step ownerLogStep) error {
				if step == at {
					return s.DataStore.MarkMachineOwnerIdentityDuplicitous(owner, 1)
				}
				return nil
			}
			if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); !errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
				t.Fatalf("anchored for an owner identity marked duplicitous: %v", err)
			}
			if kept := keptOwnerLog(t, s, owner); len(kept) != 1 {
				t.Fatalf("the kept log has %d events", len(kept))
			}
			// Marked before the reservation, the place is not reserved either.
			if res, _ := s.DataStore.OwnerLogReservations(owner); at == ownerLogBeforeReserving && len(res) != 0 {
				t.Fatalf("%d places were reserved for an owner identity marked duplicitous", len(res))
			}
		})
	}
}

// A duplicitous owner identity's log is not sent again: its job ends at the
// next pass, and it is not queued when the core starts (ADR-087 decision 10).
func TestADuplicitousOwnerLogIsNotSentAgain(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.goesDown()
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)
	if err := s.DataStore.MarkMachineOwnerIdentityDuplicitous(owner, 1); err != nil {
		t.Fatal(err)
	}
	w.down.Store(false)
	dueNow(t, s, owner)
	s.witnessOwnLog()
	afterAPass(t, "the duplicitous log's job ends", func() bool { return !hasOwnerLogJob(s) })

	started := restartedOver(t, s)
	if hasOwnerLogJob(started) {
		t.Fatal("a duplicitous owner log was queued when the core started")
	}
	if held := w.holds(t, owner); len(held) > 1 {
		t.Fatalf("the witness was sent %d events of a duplicitous log", len(held))
	}
}

// A given-up owner identity's kept events still reach its witnesses: a
// machine may still publish the event it anchored (ADR-087 decision 7).
func TestAGivenUpOwnerLogStillReachesItsWitnesses(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.goesDown()
	ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine)
	if err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)
	if err := s.DataStore.(*store.SQLiteStore).GiveUpMachineOwnerIdentity(owner, aMachine); err != nil {
		t.Fatal(err)
	}
	w.down.Store(false)

	started := restartedOver(t, s)
	afterAPass(t, "the witness holds the given-up identity's anchor", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == ev.SAID
	})
	afterAPass(t, "its job ends", func() bool { return !hasOwnerLogJob(started) })
}

// A tick starts a pass for an owner log only once it is due: within the gap
// after a try, nothing is sent for it. Only passes that reach a send are
// counted, so a pass a kick still pending from the anchor starts, which
// returns at once within the gap, is not.
func TestATickStartsAPassForAnOwnerLogOnlyWhenItIsDue(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	var passes atomic.Int32
	s.witnessing.ownerLogHooks.Store(&ownerLogHooks{sending: func(string) { passes.Add(1) }})
	w.goesDown()
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "a pass found the log not held", func() bool {
		s.witnessing.witnessMu.Lock()
		defer s.witnessing.witnessMu.Unlock()
		return s.witnessing.ownerLogTries[owner].attempts == 1
	})
	before := passes.Load()
	if s.ownerLogsDue() {
		t.Fatal("an owner log is due within its gap")
	}
	s.witnessOwnLog()
	s.witnessOwnLog()
	// Nothing to wait for if the tick sends nothing; a send a tick started
	// would begin within milliseconds.
	time.Sleep(300 * time.Millisecond)
	if got := passes.Load(); got != before {
		t.Fatalf("ticks within the gap sent the log %d time(s)", got-before)
	}
	dueNow(t, s, owner)
	if !s.ownerLogsDue() {
		t.Fatal("an owner log is not due after its gap")
	}
	s.witnessOwnLog()
	afterAPass(t, "a tick after the gap sends the log", func() bool { return passes.Load() > before })
}

// The worker judges and records a duplicity under the writer's per-owner
// lock. The writer, holding the lock at a step, has a pass start that will
// find a second event at a kept place; the pass reaches the lock, the writer
// goes on and completes its anchor, and only then is the duplicity recorded,
// with the lock held by the worker. Were the worker not to take the lock, it
// would record the duplicity either while the writer held it or with the
// lock free, and the test says which.
func TestTheWorkerRecordsADuplicityOnlyUnderTheWritersLock(t *testing.T) {
	w := anOwnerLogWitness(t)
	s, owner := aWitnessedOwner(t, w)
	w.holdsTheFounding(t, s, owner)
	backup := backupOf(t, s)
	w.goesDown()
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	w.askedWhileDown(t, 2)
	restored := restoredFrom(t, s, backup)
	w.down.Store(false)
	theirs, err := restored.anchorInOwnerLog(owner, anotherMachine, 0, anotherMachine)
	if err != nil {
		t.Fatal(err)
	}
	afterAPass(t, "the witness holds the restored copy's event", func() bool {
		held := w.holds(t, owner)
		return len(held) == 2 && held[1] == theirs.SAID
	})

	lock, _ := s.ownerLog.writers.LoadOrStore(owner, &sync.Mutex{})
	var writerInside atomic.Bool
	atTheLock := make(chan struct{})
	var once sync.Once
	var marked atomic.Pointer[string]
	s.witnessing.ownerLogHooks.Store(&ownerLogHooks{
		beforeLock: func(string) { once.Do(func() { close(atTheLock) }) },
		beforeMark: func(string) {
			why := ""
			switch {
			case writerInside.Load():
				why = "the duplicity was recorded while the writer held its lock"
			case lock.(*sync.Mutex).TryLock():
				lock.(*sync.Mutex).Unlock()
				why = "the duplicity was recorded without the writer's lock held"
			}
			marked.Store(&why)
		},
	})

	// The writer's own check finds the witness silent and passes; at the step
	// before it reserves, holding the lock, it has a pass start and waits
	// until the pass is at the lock.
	w.down.Store(true)
	dueNow(t, s, owner)
	s.ownerLog.stopAt = func(step ownerLogStep) error {
		if step != ownerLogBeforeReserving {
			return nil
		}
		writerInside.Store(true)
		w.down.Store(false)
		s.witnessOwnLog()
		<-atTheLock
		return nil
	}
	// The writer's anchor ends either before the mark or refused; it never
	// signs after it.
	ev, err := s.anchorInOwnerLog(owner, aMachine, 1, aMachinesRotation)
	writerInside.Store(false)
	if err != nil && !errors.Is(err, store.ErrOwnerIdentityDuplicitous) {
		t.Fatal(err)
	}
	afterAPass(t, "the duplicity is recorded", func() bool { return marked.Load() != nil })
	if why := *marked.Load(); why != "" {
		t.Fatal(why)
	}
	if err == nil {
		kept := keptOwnerLog(t, s, owner)
		if len(kept) != 3 || ev.SN != 2 {
			t.Fatalf("the anchor completed with %d kept events at %d", len(kept), ev.SN)
		}
	}
	afterAPass(t, "the owner identity is recorded duplicitous", func() bool {
		id, _, _ := s.DataStore.MachineOwnerIdentity(owner)
		return id.DuplicitousAt != nil && *id.DuplicitousAt == 1
	})
}
