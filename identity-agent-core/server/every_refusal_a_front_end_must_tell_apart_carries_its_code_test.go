package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
)

// A front end has to be able to tell which refusal an answer is about, and
// matching on the English sentence breaks whenever the wording changes. Each
// refusal below carries its own code in the error body, beside the sentence,
// and the tests here get at them the way a client does: through the routes.

// aSplitAcrossHolders is a way in split across three holders, needing two of
// them, as an owner chooses when a backup must be shared.
func aSplitAcrossHolders(t *testing.T) backup.HowTheWayInIsSplit {
	t.Helper()
	split := backup.HowTheWayInIsSplit{Needed: 2}
	for i := 0; i < 3; i++ {
		seed := make([]byte, 64)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		_, pub, err := backup.DeriveSealKeypair(seed)
		if err != nil {
			t.Fatal(err)
		}
		split.Holders = append(split.Holders, backup.ShareHolder{
			ID:           fmt.Sprintf("EHolder%d", i),
			Kind:         "witness",
			PublicKeyB64: backup.EncodeB64(pub),
		})
	}
	return split
}

// anArchiveBuiltHere makes an archive the way the backup package writes one,
// for a verify that must refuse it.
func anArchiveBuiltHere(t *testing.T, req backup.ExportRequest) []byte {
	t.Helper()
	made, err := (&backup.Collector{DataDir: t.TempDir()}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}}, req)
	if err != nil {
		t.Fatal(err)
	}
	return made.Bytes
}

// anEmptyBundle is a bundle carrying nothing, enough for an archive written
// only to be refused.
func anEmptyBundle() *backup.PayloadBundle {
	return &backup.PayloadBundle{Sections: map[string][]byte{}}
}

func TestAVerifyRefusalCarriesItsCode(t *testing.T) {
	s := newAuthTestServer(t)
	ownerSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	_, machineKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	split := aSplitAcrossHolders(t)

	ask := func(t *testing.T, archive []byte, body map[string]any) (int, string) {
		t.Helper()
		body["archive_b64"] = base64.StdEncoding.EncodeToString(archive)
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/verify", string(raw)))
		return w.Code, w.Body.String()
	}

	for _, c := range []struct {
		what    string
		archive []byte
		body    map[string]any
		code    string
		says    string
	}{
		{
			what: "the right words that are not enough",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodeNeedsShares,
			says: "the recovery words are right",
		},
		{
			what: "the wrong words",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				BIP39Seed: ownerSeed, MachineSigningKey: machineKey,
				Split: split, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": otherWords,
				"expected_writer_key_b64": base64.StdEncoding.EncodeToString(machineKey.Public().(ed25519.PublicKey))},
			code: backup.CodeWordsDoNotOpen,
			says: "those words do not open this backup",
		},
		{
			what: "an archive whose second factor is a passphrase, with none given",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Passphrase: "a second factor", Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodePassphraseRequired,
			says: "requires a passphrase as well as a key",
		},
		{
			what: "an archive signed by a machine nobody recorded",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				BIP39Seed: ownerSeed, MachineSigningKey: machineKey, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodeNoRecordOfItsMachines,
			says: "no record of which machines",
		},
	} {
		code, body := ask(t, c.archive, c.body)
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("%s answered %d: %s", c.what, code, body)
		}
		if got := theCodeIn(body); got != c.code {
			t.Fatalf("%s carried code %q, want %q: %s", c.what, got, c.code, body)
		}
		if !strings.Contains(body, c.says) {
			t.Fatalf("%s no longer says what it used to: %s", c.what, body)
		}
	}
}

// theCodeIn reads a refusal body's code, whatever else it carries.
func theCodeIn(body string) string {
	var out struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	return out.Code
}

func TestAnActivateRefusalCarriesItsCode(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)

	start := func(t *testing.T, s *CoreServer, archive []byte, writerKey []byte) recovery.Session {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"archive_b64":             base64.StdEncoding.EncodeToString(archive),
			"mnemonic":                sealTestMnemonic,
			"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writerKey)})
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
		if w.Code != http.StatusCreated {
			t.Fatalf("start: %d %s", w.Code, w.Body)
		}
		var sess recovery.Session
		if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
			t.Fatal(err)
		}
		return sess
	}
	activate := func(t *testing.T, s *CoreServer, id, mnemonic string, writerKey []byte) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic,
			"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writerKey)})
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+id+"/activate", string(body)))
		return w.Code, w.Body.String()
	}

	// Still inside the waiting period.
	waitingMachine, ownerSeed := anOwnedMachine(t)
	waitingWriter := writerOf(t, waitingMachine)
	waitingArchive := aScheduledArchive(t, waitingMachine, ownerSeed)
	waiting := aFreshMachine(t)
	waitBody, _ := json.Marshal(map[string]any{"wait": true})
	w := httptest.NewRecorder()
	waiting.buildRouter().ServeHTTP(w, local("PUT", "/api/recovery/restore-wait", string(waitBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("choosing to wait: %d %s", w.Code, w.Body)
	}
	sess := start(t, waiting, waitingArchive, waitingWriter)
	code, body := activate(t, waiting, sess.ID, sealTestMnemonic, waitingWriter)
	if code != http.StatusConflict || theCodeIn(body) != recovery.CodeCancelWindowActive {
		t.Fatalf("a recovery inside its window answered %d %q, want code %q", code, body,
			recovery.CodeCancelWindowActive)
	}
	aSentenceIsKept(t, body, "recovery cancel window active until")

	// Held, so somebody has a chance to notice and stop it.
	heldMachine, ownerSeed := anOwnedMachine(t)
	if err := heldMachine.recoveryService().SaveDuressPolicy(recovery.DuressPolicy{
		Protection: recovery.DuressWait, WaitHours: 24,
	}); err != nil {
		t.Fatal(err)
	}
	heldWriter := writerOf(t, heldMachine)
	heldArchive := aScheduledArchive(t, heldMachine, ownerSeed)
	held := aFreshMachine(t)
	sess = start(t, held, heldArchive, heldWriter)
	held.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, held, sess.ID, sealTestMnemonic, heldWriter)
	if code != http.StatusConflict || theCodeIn(body) != recovery.CodeHeldForDuress {
		t.Fatalf("a held recovery answered %d %q, want code %q", code, body, recovery.CodeHeldForDuress)
	}
	aSentenceIsKept(t, body, "this identity holds a recovery for 24 hours")

	// The words at the end of the wait that do not open the archive.
	wordsMachine, ownerSeed := anOwnedMachine(t)
	wordsWriter := writerOf(t, wordsMachine)
	wordsArchive := aScheduledArchive(t, wordsMachine, ownerSeed)
	restoring := aFreshMachine(t)
	sess = start(t, restoring, wordsArchive, wordsWriter)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, restoring, sess.ID, otherWords, wordsWriter)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a wrong phrase at the end answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "those words do not open this archive")

	// A second activation while one is running.
	busyMachine, ownerSeed := anOwnedMachine(t)
	busyWriter := writerOf(t, busyMachine)
	busyArchive := aScheduledArchive(t, busyMachine, ownerSeed)
	busy := aFreshMachine(t)
	sess = start(t, busy, busyArchive, busyWriter)
	svc := busy.recoveryService()
	inside, release, done := make(chan struct{}), make(chan struct{}), make(chan *httptest.ResponseRecorder, 1)
	rot := svc.RotateRestored
	svc.RotateRestored = func(aid string) (*recovery.RotationResult, error) {
		close(inside)
		<-release
		return rot(aid)
	}
	t.Cleanup(func() { svc.RotateRestored = rot })
	go func() {
		w := httptest.NewRecorder()
		busy.buildRouter().ServeHTTP(w, activateRequest(t, busy, sess.ID, sealTestMnemonic, busyWriter))
		done <- w
	}()
	<-inside
	code, body = activate(t, busy, sess.ID, sealTestMnemonic, busyWriter)
	close(release)
	<-done
	if code != http.StatusConflict || theCodeIn(body) != recovery.CodeActivationInProgress {
		t.Fatalf("a second activation answered %d %q, want code %q", code, body,
			recovery.CodeActivationInProgress)
	}
	aSentenceIsKept(t, body, "this recovery is being activated now")
}

// aSentenceIsKept fails when a refusal body no longer says what a client
// matching on today's words expects.
func aSentenceIsKept(t *testing.T, body, says string) {
	t.Helper()
	if !strings.Contains(body, says) {
		t.Fatalf("a refusal no longer says %q: %s", says, body)
	}
}

// activateRequest is the request a client sends to finish a recovery.
func activateRequest(t *testing.T, s *CoreServer, id, mnemonic string, writerKey []byte) *http.Request {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writerKey)})
	return local("POST", "/api/recovery/sessions/"+id+"/activate", string(body))
}

// The owner's copy from a machine given no owner's key to seal to carries its
// own code, so a front end can tell it from the other refusals the route
// answers with 409.
func TestTheOwnersCopyNamesNoOwnerKeyToSealTo(t *testing.T) {
	// A founded machine that was never given an owner's key, as a person's own
	// Identity Agent is before its owner seals one in.
	s := aRentedMachine(t, false, 11)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/owners-copy", ""))
	if w.Code != http.StatusConflict {
		t.Fatalf("a machine with no owner's key handed over a copy: %d %s", w.Code, w.Body)
	}
	if got := theCodeIn(w.Body.String()); got != backup.CodeNoOwnerKeyToSealTo {
		t.Fatalf("the refusal carried code %q, want %q: %s", got, backup.CodeNoOwnerKeyToSealTo, w.Body)
	}
	if !strings.Contains(w.Body.String(), refusedOwnersCopy) {
		t.Fatalf("the refusal no longer says where a backup can be saved from: %s", w.Body)
	}
}
