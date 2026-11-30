package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// aWitnessThatMayStopTakingEvents is bob's witness surface behind a front at
// the address a listed witness operator serves (its routes at the root, as
// bob's are under /api) that, while closed, still answers reads and refuses
// every event sent to it, as a witness does that is up and not accepting new
// events.
type aWitnessThatMayStopTakingEvents struct {
	url    string
	closed atomic.Bool
}

func frontOf(t *testing.T, bob *peerAgent) *aWitnessThatMayStopTakingEvents {
	t.Helper()
	target, err := url.Parse(bob.base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	f := &aWitnessThatMayStopTakingEvents{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.closed.Load() && r.Method != http.MethodGet {
			http.Error(w, "not taking events now", http.StatusServiceUnavailable)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			r.URL.Path = "/api" + r.URL.Path
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.url = srv.URL
	return f
}

// anOwnedMachineWitnessedBy is anOwnedMachine whose identity names bob as its
// one witness, and whose founding bob holds with its receipt.
func anOwnedMachineWitnessedBy(t *testing.T, bob *peerAgent) (*CoreServer, []byte) {
	t.Helper()
	s := aCoreThatHoldsItsKey(t)
	root, err := ensureRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	seedAt := func(gen int) []byte {
		seed, err := backup.DerivePairwiseSeed(root, 0, gen)
		if err != nil {
			t.Fatal(err)
		}
		return seed
	}
	icp, err := keriengine.New().Incept(drivers.InceptionRequest{
		PublicKey: verkeyOf(seedAt(0)), NextPublicKey: verkeyOf(seedAt(1)), Name: "owned",
		Witnesses: []string{bob.witnessKey}, Toad: 1,
		Sign: func(raw []byte) (string, error) { return signEventBytes(raw, seedAt(0)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(icp.RawBytesB64)
	sig, err := signEventBytes(raw, seedAt(0))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveIdentity(store.IdentityState{AID: icp.AID, PublicKey: icp.PublicKey,
		NextKeyDigest: icp.NextKeyDigest, EventCount: 1}); err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.SaveEvent(store.EventRecord{AID: icp.AID, SequenceNumber: 0, EventType: "icp",
		EventJSON: string(raw), PublicKey: icp.PublicKey, NextKeyDigest: icp.NextKeyDigest,
		RawBytesB64: icp.RawBytesB64, CesrSignature: sig, Signatures: []string{sig}}); err != nil {
		t.Fatal(err)
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		t.Fatal(err)
	}
	bob.willWitnessFor(t, icp.AID)
	if err := bob.takes(t, icp.AID, raw, sig); err != nil {
		t.Fatalf("the witness would not take the founding: %v", err)
	}

	ownerSeed, _ := sealTestOwner(t, s)
	phraseSeed, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	pub, _ := backup.DeriveSealPublicKey(phraseSeed)
	if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}); err != nil {
		t.Fatal(err)
	}
	return s, ownerSeed
}

// rotatesAndBobTakesIt rotates s's identity, as its owner would on the machine
// the backup came from, and bob witnesses the rotation.
func rotatesAndBobTakesIt(t *testing.T, s *CoreServer, bob *peerAgent) {
	t.Helper()
	keys, err := s.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	aid := s.thisIdentityAgentsIdentifier()
	rotated, err := s.rotateCarryingTheCommitment(aid, keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	s.recordOwnRotation(rotated)
	raw, _ := base64.StdEncoding.DecodeString(rotated.RawBytesB64)
	if err := bob.takes(t, aid, raw, rotated.Signatures[0]); err != nil {
		t.Fatalf("the witness would not take the rotation: %v", err)
	}
}

// theOnlySession is the one recovery session s holds.
func theOnlySession(t *testing.T, s *CoreServer) recovery.Session {
	t.Helper()
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("GET", "/api/recovery/sessions", ""))
	var out struct {
		Sessions []recovery.Session `json:"sessions"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Sessions) != 1 {
		t.Fatalf("%d sessions held: %s", len(out.Sessions), w.Body)
	}
	return out.Sessions[0]
}

// activateAgain is the client's activate call on the session s holds.
func activateAgain(t *testing.T, s *CoreServer, mnemonic string, writer []byte) *httptest.ResponseRecorder {
	t.Helper()
	sess := theOnlySession(t, s)
	body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer)})
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(body)))
	return w
}

// restartsItsRecoveryService has s read its recovery sessions from disk again,
// as it does after a restart.
func restartsItsRecoveryService(s *CoreServer) {
	recoveryMu.Lock()
	s.RecoveryService = nil
	recoveryMu.Unlock()
	s.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
}

// The witnessed log is the backup's, so the restore rotates; the rotation
// counts as done only once the witness holds it with its receipt. While the
// witness is not taking events the activation waits, saying why, and the
// session is written down at the stage it reached: after a restart the next
// activation does not import again or rotate again, and finishes once the
// witness takes the rotation.
func TestARestoreRotatesOnlyFromTheWitnessedLogAndWaitsForItsReceipts(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	front := frontOf(t, bob)
	machine, ownerSeed := anOwnedMachineWitnessedBy(t, bob)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restored := aFreshMachine(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, front.url)
	front.closed.Store(true)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writer)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "witnesses") {
		t.Fatalf("the activation did not wait for the witness's receipt: %d %s", w.Code, w.Body)
	}
	sess := theOnlySession(t, restored)
	if sess.State != recovery.SessionActivating || sess.Stage != recovery.StageRotated || sess.Waiting == "" {
		t.Fatalf("the session does not say it is waiting at its rotation: %+v", sess)
	}
	aid := machine.thisIdentityAgentsIdentifier()
	events, _ := restored.DataStore.GetEvents(aid)
	if len(events) != 2 {
		t.Fatalf("%d events after the rotation, want 2", len(events))
	}

	restartsItsRecoveryService(restored)
	front.closed.Store(false)
	if w := activateAgain(t, restored, sealTestMnemonic, writer); w.Code != http.StatusOK {
		t.Fatalf("once the witness takes the rotation the restore does not finish: %d %s", w.Code, w.Body)
	}
	if again, _ := restored.DataStore.GetEvents(aid); len(again) != 2 {
		t.Fatalf("resuming made %d events, want the same 2", len(again))
	}
	held, _ := bob.svc.Store.GetKelEvents(aid)
	if len(held) != 2 {
		t.Fatalf("the witness holds %d events, want 2", len(held))
	}
}

// The owner rotated on the old machine after the backup was made, and the
// witness holds that rotation. Restoring the backup would rotate again from
// the old place, so it is refused, saying the identity has moved on, with both
// tips, and nothing is written; the session stays open.
func TestARestoreOfABackupTheIdentityHasMovedOnFromIsRefused(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	machine, ownerSeed := anOwnedMachineWitnessedBy(t, bob)
	archive := aScheduledArchive(t, machine, ownerSeed)
	rotatesAndBobTakesIt(t, machine, bob)

	restored := aFreshMachine(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "moved on since this backup") ||
		!strings.Contains(w.Body.String(), "ends at 0") || !strings.Contains(w.Body.String(), "to 1") {
		t.Fatalf("an old backup was not refused with both tips: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)
	if sess := theOnlySession(t, restored); sess.Stage != "" || !strings.Contains(sess.Waiting, "moved on") {
		t.Fatalf("the session does not say why: %+v", sess)
	}
}

// The witness cannot be reached. The restore waits, saying why, and writes
// nothing; once the witness answers, the same session finishes.
func TestARestoreWaitsWhileTheWitnessesCannotBeReached(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	machine, ownerSeed := anOwnedMachineWitnessedBy(t, bob)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restored := aFreshMachine(t)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	pointTheBootstrapPoolAt(t, bob.witnessKey, gone.URL)
	w := restoreThrough(t, restored, archive, sealTestMnemonic, writer)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "answered") {
		t.Fatalf("an unreachable witness did not make the restore wait: %d %s", w.Code, w.Body)
	}
	theStoreIsEmpty(t, restored)

	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := activateAgain(t, restored, sealTestMnemonic, writer); w.Code != http.StatusOK {
		t.Fatalf("once the witness answers the restore does not finish: %d %s", w.Code, w.Body)
	}
	if _, err := secureenclave.LoadRootSeed(restored.DataDir); err != nil {
		t.Fatalf("nothing was restored: %v", err)
	}
}
