package server

import (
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
	"identity-agent-core/store"
	"identity-agent-core/store/storetest"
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
// for a verify that must refuse it. It is signed by no identity unless req
// names a signer.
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

// aSignedArchiveBuiltHere is anArchiveBuiltHere for an archive of a real
// identity: one founded with the keys the person's words (sealTestMnemonic)
// derive, whose state and key log the archive carries, signed by it as every
// archive is. A restore that refuses it refuses it for what the test made of
// it, and not for a missing signature.
func aSignedArchiveBuiltHere(t *testing.T, req backup.ExportRequest) []byte {
	t.Helper()
	raw, _ := aSignedArchiveAndItsSigner(t, req)
	return raw
}

// aSignedArchiveAndItsSigner is aSignedArchiveBuiltHere with the signer that
// signed it as its identity, for a test that changes the header and signs it
// again. The signer is the one an Identity Agent's own server gives its
// backup service (backup.LogSigner), over the store the identity was founded
// in, with the key its root seed derives.
func aSignedArchiveAndItsSigner(t *testing.T, req backup.ExportRequest) ([]byte, backup.ArchiveSigner) {
	t.Helper()
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	founded, err := storetest.Found(st, devicekind.PersonsDevice, seed)
	if err != nil {
		t.Fatal(err)
	}
	state, err := st.GetIdentity()
	if err != nil || state == nil {
		t.Fatalf("the identity founded was not read back: %v", err)
	}
	identity, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	events, err := json.Marshal(storetest.EventsOf(founded.Log))
	if err != nil {
		t.Fatal(err)
	}
	req.Bundle = anEmptyBundle()
	for _, sec := range []backup.PayloadSection{
		{Name: "identity_state", Data: identity},
		{Name: backup.KeyLogSection, Data: events},
	} {
		req.Bundle.Ordered = append(req.Bundle.Ordered, sec)
		req.Bundle.Sections[sec.Name] = sec.Data
	}
	req.ArchiveSigner = backup.LogSigner{Store: st, OwnKey: founded.OwnKey(0)}
	made, err := (&backup.Collector{DataDir: t.TempDir(), Store: st}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}}, req)
	if err != nil {
		t.Fatal(err)
	}
	return made.Bytes, req.ArchiveSigner
}

// signedAgain signs again, at the place it already names, a header a test
// changed after it was signed, so that the change is one the identity's key
// holder made and not one somebody without the key made.
func signedAgain(t *testing.T, arch *backup.ArchiveFile, signer backup.ArchiveSigner) {
	t.Helper()
	place, err := signer.KeysAt(arch.Manifest.KelSN)
	if err != nil {
		t.Fatal(err)
	}
	arch.Manifest.IdentitySigs = nil
	text, err := backup.ArchiveText(arch.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.IdentitySigs, err = signer.Sign(text, place); err != nil {
		t.Fatal(err)
	}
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
	split := aSplitAcrossHolders(t)
	bodyAltered, err := backup.DecodeArchive(aSignedArchiveBuiltHere(t, backup.ExportRequest{Mnemonic: sealTestMnemonic}))
	if err != nil {
		t.Fatal(err)
	}
	bodyAltered.Ciphertext = append([]byte(nil), bodyAltered.Ciphertext...)
	bodyAltered.Ciphertext[0] ^= 0xff
	signedThenBodyAltered, err := backup.EncodeArchive(bodyAltered)
	if err != nil {
		t.Fatal(err)
	}
	notSigned := anArchiveBuiltHere(t, backup.ExportRequest{BIP39Seed: ownerSeed, Bundle: anEmptyBundle()})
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
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodeNeedsShares,
			says: "the recovery words are right",
		},
		{
			what: "the wrong words",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split}),
			body: map[string]any{"mnemonic": otherWords},
			code: backup.CodeWordsDoNotOpen,
			says: "those words do not open this backup",
		},
		{
			what: "an archive whose second factor is a passphrase, with none given",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Passphrase: "a second factor"}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: backup.CodePassphraseRequired,
			says: "requires a passphrase as well as a key",
		},
		{
			what:    "an archive whose body was altered after its identity signed it",
			archive: signedThenBodyAltered,
			body:    map[string]any{"mnemonic": sealTestMnemonic},
			code:    backup.CodeCiphertextMismatch,
			says:    "the archive's ciphertext is not the one its header names",
		},
		{
			what:    "an archive its identity did not sign",
			archive: notSigned,
			body:    map[string]any{"mnemonic": sealTestMnemonic},
			code:    backup.CodeArchiveNotSigned,
			says:    "does not carry its identity's signature",
		},
		{
			// A request may still carry what a restore once took to pass
			// over who wrote an archive. Nothing reads it.
			what:    "an archive its identity did not sign, asked for with the fields a restore no longer reads",
			archive: notSigned,
			body: map[string]any{"mnemonic": sealTestMnemonic, "accept_unattributed": true,
				"expected_writer_key_b64": base64.StdEncoding.EncodeToString(make([]byte, 32))},
			code: backup.CodeArchiveNotSigned,
			says: "does not carry its identity's signature",
		},
		{
			what: "an incremental backup on its own",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, SnapshotType: backup.SnapshotDelta}),
			body: map[string]any{"mnemonic": sealTestMnemonic},
			code: recovery.CodeIncrementalBackup,
			says: "cannot be restored on its own",
		},
		{
			what: "a phrase of the wrong length",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic}),
			body: map[string]any{"mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"},
			code: backup.CodeNotARecoveryPhrase,
			says: "a recovery phrase is 24 words, got 11",
		},
		{
			what: "twelve words BIP39 calls a phrase",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic}),
			body: map[string]any{"mnemonic": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"},
			code: backup.CodeNotARecoveryPhrase,
			says: "a recovery phrase is 24 words, got 12",
		},
		{
			what: "twenty-four words that are not a recovery phrase",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic}),
			body: map[string]any{"mnemonic": strings.TrimSpace(strings.Repeat("abandon ", 24))},
			code: backup.CodeNotARecoveryPhrase,
			says: "the checksum does not match",
		},
		{
			what: "a wrong passphrase on an archive the words open",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Passphrase: "a second factor"}),
			body: map[string]any{"mnemonic": sealTestMnemonic, "passphrase": "not the second factor"},
			code: backup.CodePassphraseDidNotOpen,
			says: "the passphrase did not open the second layer",
		},
		{
			what: "enough shares that are not what the holders were given",
			archive: aSignedArchiveBuiltHere(t, backup.ExportRequest{
				Mnemonic: sealTestMnemonic, Split: split}),
			body: map[string]any{"mnemonic": sealTestMnemonic, "shares_b64": sharesThatAreNotTheHolders()},
			code: backup.CodeSharesDoNotOpen,
			says: "at least one holder returned something that is not its share",
		},
		{
			what:    "an archive whose header was changed after its identity signed it, which the words open",
			archive: headerChanged(aSignedArchiveBuiltHere(t, backup.ExportRequest{Mnemonic: sealTestMnemonic})),
			body:    map[string]any{"mnemonic": sealTestMnemonic},
			code:    backup.CodeIdentitySignatureInvalid,
			says:    "the archive's signature by its identity does not check",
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
// of the header carries it. Each archive below is signed again by its
// identity after the change, so the signature holds and the refusal is the
// field's.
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
		made, signer := aSignedArchiveAndItsSigner(t, c.req)
		arch, err := backup.DecodeArchive(made)
		if err != nil {
			t.Fatal(err)
		}
		c.set(t, &arch.Manifest)
		signedAgain(t, arch, signer)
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

	start := func(t *testing.T, s *CoreServer, archive []byte) recovery.Session {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"archive_b64": base64.StdEncoding.EncodeToString(archive),
			"mnemonic":    sealTestMnemonic})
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
	activate := func(t *testing.T, s *CoreServer, id, mnemonic string) (int, string) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic})
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+id+"/activate", string(body)))
		return w.Code, w.Body.String()
	}

	// Still inside the waiting period.
	waitingPerson := aPersonsOwnIdentity(t)
	waitingArchive := aPersonsArchive(t, waitingPerson)
	waiting := aFreshPersonsDevice(t)
	waitBody, _ := json.Marshal(map[string]any{"wait": true})
	w := httptest.NewRecorder()
	waiting.buildRouter().ServeHTTP(w, local("PUT", "/api/recovery/restore-wait", string(waitBody)))
	if w.Code != http.StatusOK {
		t.Fatalf("choosing to wait: %d %s", w.Code, w.Body)
	}
	sess := start(t, waiting, waitingArchive)
	code, body := activate(t, waiting, sess.ID, sealTestMnemonic)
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
	heldArchive := aPersonsArchive(t, heldPerson)
	held := aFreshPersonsDevice(t)
	sess = start(t, held, heldArchive)
	held.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, held, sess.ID, sealTestMnemonic)
	if code != http.StatusConflict || theCodeIn(body) != recovery.CodeHeldForDuress {
		t.Fatalf("a held recovery answered %d %q, want code %q", code, body, recovery.CodeHeldForDuress)
	}
	aSentenceIsKept(t, body, "this identity holds a recovery for 24 hours")

	// The words at the end of the wait that do not open the archive.
	wordsPerson := aPersonsOwnIdentity(t)
	wordsArchive := aPersonsArchive(t, wordsPerson)
	restoring := aFreshPersonsDevice(t)
	sess = start(t, restoring, wordsArchive)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	code, body = activate(t, restoring, sess.ID, otherWords)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a wrong phrase at the end answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "those words do not open this backup")

	// A second activation while one is running.
	busyPerson := aPersonsOwnIdentity(t)
	busyArchive := aPersonsArchive(t, busyPerson)
	busy := aFreshPersonsDevice(t)
	sess = start(t, busy, busyArchive)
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
		busy.buildRouter().ServeHTTP(w, activateRequest(t, busy, sess.ID, sealTestMnemonic))
		done <- w
	}()
	<-inside
	code, body = activate(t, busy, sess.ID, sealTestMnemonic)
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
func activateRequest(t *testing.T, s *CoreServer, id, mnemonic string) *http.Request {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"mnemonic": mnemonic})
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
