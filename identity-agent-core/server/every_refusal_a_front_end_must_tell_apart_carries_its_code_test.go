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
	"identity-agent-core/devicekind"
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
	// The words are taken only on a person's device; a machine refuses them
	// before it reads anything (TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake).
	s.kind = devicekind.PersonsDevice
	ownerSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	_, machineKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	split := aSplitAcrossHolders(t)
	machinePub := base64.StdEncoding.EncodeToString(machineKey.Public().(ed25519.PublicKey))
	_, anotherMachine, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machineSigned := anArchiveBuiltHere(t, backup.ExportRequest{
		BIP39Seed: ownerSeed, MachineSigningKey: machineKey, Bundle: anEmptyBundle()})
	bodyAltered, err := backup.DecodeArchive(machineSigned)
	if err != nil {
		t.Fatal(err)
	}
	bodyAltered.Ciphertext = append([]byte(nil), bodyAltered.Ciphertext...)
	bodyAltered.Ciphertext[0] ^= 0xff
	machineSignedAltered, err := backup.EncodeArchive(bodyAltered)
	if err != nil {
		t.Fatal(err)
	}
	headerChanged := func(archive []byte) []byte {
		arch, err := backup.DecodeArchive(archive)
		if err != nil {
			t.Fatal(err)
		}
		arch.Manifest.CreatedAt = "1999-01-01T00:00:00Z"
		changed, err := backup.EncodeArchive(arch)
		if err != nil {
			t.Fatal(err)
		}
		return changed
	}

	// Starting a recovery runs the same checks as verifying an archive, so
	// each refusal is asked of both.
	ask := func(t *testing.T, route string, archive []byte, body map[string]any) (int, string) {
		t.Helper()
		body["archive_b64"] = base64.StdEncoding.EncodeToString(archive)
		raw, _ := json.Marshal(body)
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", route, string(raw)))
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
		{
			what:    "a machine-signed archive whose body was altered",
			archive: machineSignedAltered,
			body:    map[string]any{"mnemonic": sealTestMnemonic, "expected_writer_key_b64": machinePub},
			code:    backup.CodeArchiveReplaced,
			says:    "signature does not match its contents",
		},
		{
			what: "an archive that does not say who wrote it",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				BIP39Seed: ownerSeed, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodeArchiveUnattributed,
			says: "does not say who wrote it",
		},
		{
			what:    "an archive signed by a machine other than the one expected",
			archive: machineSigned,
			body: map[string]any{"mnemonic": sealTestMnemonic,
				"expected_writer_key_b64": base64.StdEncoding.EncodeToString(anotherMachine.Public().(ed25519.PublicKey))},
			code: backup.CodeWriterKeyMismatch,
			says: "signed by a different machine",
		},
		{
			what: "an incremental backup on its own",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, SnapshotType: backup.SnapshotDelta, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: recovery.CodeIncrementalBackup,
			says: "cannot be restored on its own",
		},
		{
			what: "a phrase of the wrong length",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"},
			code: backup.CodeNotARecoveryPhrase,
			says: "a recovery phrase is 24 words, got 11",
		},
		{
			what: "twelve words BIP39 calls a phrase",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
			code: backup.CodeNotARecoveryPhrase,
			says: "a recovery phrase is 24 words, got 12",
		},
		{
			what: "twenty-four words that are not a recovery phrase",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": strings.TrimSpace(strings.Repeat("abandon ", 24))},
			code: backup.CodeNotARecoveryPhrase,
			says: "the checksum does not match",
		},
		{
			what: "a wrong passphrase on an archive the words open",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Passphrase: "a second factor", Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic, "passphrase": "not the second factor"},
			code: backup.CodePassphraseDidNotOpen,
			says: "the passphrase did not open the second layer",
		},
		{
			what: "enough shares that are not what the holders were given",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": sealTestMnemonic, "shares_b64": sharesThatAreNotTheHolders()},
			code: backup.CodeSharesDoNotOpen,
			says: "at least one holder returned something that is not its share",
		},
		{
			what: "a split archive marked with the words and then altered, which the words open",
			archive: headerChanged(anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split, Bundle: anEmptyBundle()})),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodeArchiveReplaced,
			says: "these words open this backup, but its mark of who wrote it was not made with them",
		},
		{
			what: "a split archive marked with the words, and other words",
			archive: anArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split, Bundle: anEmptyBundle()}),
			body: map[string]any{"mnemonic": otherWords},
			code: backup.CodeWordsDoNotOpen,
			says: "either the words are wrong or the backup is not this person's",
		},
	} {
		for _, route := range []string{"/api/recovery/verify", "/api/recovery/start"} {
			body := map[string]any{}
			for k, v := range c.body {
				body[k] = v
			}
			code, answer := ask(t, route, c.archive, body)
			if code != http.StatusUnprocessableEntity {
				t.Fatalf("%s: %s answered %d: %s", route, c.what, code, answer)
			}
			if got := theCodeIn(answer); got != c.code {
				t.Fatalf("%s: %s carried code %q, want %q: %s", route, c.what, got, c.code, answer)
			}
			if !strings.Contains(answer, c.says) {
				t.Fatalf("%s: %s does not say %q: %s", route, c.what, c.says, answer)
			}
		}
	}
}

// A header nonce of the wrong length is refused before use, whichever field
// of the header carries it. Each archive below is marked again after the
// change, so the mark holds and the open reaches the field.
func TestAHeaderNonceOfTheWrongLengthIsRefusedBeforeUse(t *testing.T) {
	s := newAuthTestServer(t)
	// The words are taken only on a person's device; a machine refuses them
	// before it reads anything (TestAMachineTakesNoOwnersWordsAndKeepsNothingTheyMake).
	s.kind = devicekind.PersonsDevice
	ownerSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerSealKey, err := backup.DeriveSealPublicKey(ownerSeed)
	if err != nil {
		t.Fatal(err)
	}
	short := backup.EncodeB64([]byte("8 bytes."))

	for _, c := range []struct {
		field      string
		req        backup.ExportRequest
		passphrase string
		set        func(t *testing.T, m *backup.Manifest)
	}{
		{
			field: "the body's nonce",
			req:   backup.ExportRequest{Mnemonic: sealTestMnemonic},
			set:   func(_ *testing.T, m *backup.Manifest) { m.PayloadNonceB64 = short },
		},
		{
			field: "the nonce of a slot the words open",
			req:   backup.ExportRequest{Mnemonic: sealTestMnemonic},
			set: func(t *testing.T, m *backup.Manifest) {
				if len(m.KeySlots) != 1 {
					t.Fatalf("expected one key slot, found %d", len(m.KeySlots))
				}
				m.KeySlots[0].NonceB64 = short
			},
		},
		{
			field: "the nonce of a slot sealed to the owner's key",
			req:   backup.ExportRequest{BIP39Seed: ownerSeed, SealToPublicKeys: [][]byte{ownerSealKey}},
			set: func(_ *testing.T, m *backup.Manifest) {
				for i := range m.KeySlots {
					m.KeySlots[i].NonceB64 = short
				}
			},
		},
		{
			field: "the envelope's nonce",
			req:   backup.ExportRequest{Mnemonic: sealTestMnemonic, Split: aSplitAcrossHolders(t)},
			set:   func(_ *testing.T, m *backup.Manifest) { m.BootstrapNonceB64 = short },
		},
		{
			field:      "the second layer's nonce",
			req:        backup.ExportRequest{Mnemonic: sealTestMnemonic, Passphrase: "a second factor"},
			passphrase: "a second factor",
			set:        func(_ *testing.T, m *backup.Manifest) { m.AndNonceB64 = short },
		},
	} {
		c.req.Bundle = anEmptyBundle()
		arch, err := backup.DecodeArchive(anArchiveBuiltHere(t, c.req))
		if err != nil {
			t.Fatal(err)
		}
		c.set(t, &arch.Manifest)
		if err := backup.SignWithSeed(arch, ownerSeed); err != nil {
			t.Fatal(err)
		}
		changed, err := backup.EncodeArchive(arch)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]any{
			"archive_b64": base64.StdEncoding.EncodeToString(changed),
			"mnemonic":    sealTestMnemonic,
			"passphrase":  c.passphrase,
		})
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/verify", string(raw)))
		var answer struct {
			Details string `json:"details"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &answer)
		if w.Code != http.StatusUnprocessableEntity || answer.Details == "" {
			t.Fatalf("%s of the wrong length answered %d %q, want a refusal that says why",
				c.field, w.Code, w.Body.String())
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
	waitingPerson := aPersonsOwnIdentity(t)
	waitingWriter := writerOf(t, waitingPerson)
	waitingArchive := aPersonsArchive(t, waitingPerson)
	waiting := aFreshPersonsDevice(t)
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
	heldPerson := aPersonsOwnIdentity(t)
	if err := heldPerson.recoveryService().SaveDuressPolicy(recovery.DuressPolicy{
		Protection: recovery.DuressWait, WaitHours: 24,
	}); err != nil {
		t.Fatal(err)
	}
	heldWriter := writerOf(t, heldPerson)
	heldArchive := aPersonsArchive(t, heldPerson)
	held := aFreshPersonsDevice(t)
	sess = start(t, held, heldArchive, heldWriter)
	held.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, held, sess.ID, sealTestMnemonic, heldWriter)
	if code != http.StatusConflict || theCodeIn(body) != recovery.CodeHeldForDuress {
		t.Fatalf("a held recovery answered %d %q, want code %q", code, body, recovery.CodeHeldForDuress)
	}
	aSentenceIsKept(t, body, "this identity holds a recovery for 24 hours")

	// The words at the end of the wait that do not open the archive.
	wordsPerson := aPersonsOwnIdentity(t)
	wordsWriter := writerOf(t, wordsPerson)
	wordsArchive := aPersonsArchive(t, wordsPerson)
	restoring := aFreshPersonsDevice(t)
	sess = start(t, restoring, wordsArchive, wordsWriter)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, restoring, sess.ID, otherWords, wordsWriter)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a wrong phrase at the end answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "these words do not match this backup")

	// A second activation while one is running.
	busyPerson := aPersonsOwnIdentity(t)
	busyWriter := writerOf(t, busyPerson)
	busyArchive := aPersonsArchive(t, busyPerson)
	busy := aFreshPersonsDevice(t)
	sess = start(t, busy, busyArchive, busyWriter)
	svc := busy.recoveryService()
	inside, release, done := make(chan struct{}), make(chan struct{}), make(chan *httptest.ResponseRecorder, 1)
	rot := svc.RotateRestored
	svc.RotateRestored = func(aid string, with recovery.RotateWith) (*recovery.RotationResult, error) {
		close(inside)
		<-release
		return rot(aid, with)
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
