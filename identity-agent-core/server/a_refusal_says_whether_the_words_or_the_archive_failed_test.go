package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
)

// startARecoveryForACodeTest opens a session through the route a client uses,
// with the archive and the writer the starting request names.
func startARecoveryForACodeTest(t *testing.T, s *CoreServer, archive []byte, mnemonic string, writer []byte) recovery.Session {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"archive_b64":             base64.StdEncoding.EncodeToString(archive),
		"mnemonic":                mnemonic,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start answered %d: %s", w.Code, w.Body)
	}
	var sess recovery.Session
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	return sess
}

// activateThroughTheRoute finishes a recovery through the route a client uses.
func activateThroughTheRoute(t *testing.T, s *CoreServer, id, mnemonic string, writer []byte) (int, string) {
	t.Helper()
	return activateThroughTheRouteWithPassphrase(t, s, id, mnemonic, "", writer)
}

// activateThroughTheRouteWithPassphrase does the same for an archive that has
// a second factor.
func activateThroughTheRouteWithPassphrase(t *testing.T, s *CoreServer, id, mnemonic, passphrase string, writer []byte) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"mnemonic":                mnemonic,
		"passphrase":              passphrase,
		"expected_writer_key_b64": base64.StdEncoding.EncodeToString(writer),
	})
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+id+"/activate", string(body)))
	return w.Code, w.Body.String()
}

// putAnotherArchiveInTheWaitingSession replaces the sealed archive a waiting
// session holds on disk, as somebody able to write to that destination could,
// and makes the service read it back as it would after a restart.
func putAnotherArchiveInTheWaitingSession(t *testing.T, s *CoreServer, id string, archive []byte) {
	t.Helper()
	path := filepath.Join(s.DataDir, "recovery_sessions", id+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var persisted map[string]any
	if err := json.Unmarshal(raw, &persisted); err != nil {
		t.Fatal(err)
	}
	persisted["archive_b64"] = base64.StdEncoding.EncodeToString(archive)
	raw, err = json.Marshal(persisted)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	restartsItsRecoveryService(s)
}

// anArchiveMadeForARefusal is an archive assembled only to be refused at
// activation, so it need not carry an identity.
func anArchiveMadeForARefusal(t *testing.T, req backup.ExportRequest) []byte {
	t.Helper()
	made, err := (&backup.Collector{}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}}, req)
	if err != nil {
		t.Fatal(err)
	}
	return made.Bytes
}

// The start route checks who wrote the archive too. A seed mark that the words
// do not reproduce is answered there as the words, with the words code.
func TestAStartRouteSeedMarkTheWordsDoNotReproduceAnswersAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	ownerSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerSealKey, err := backup.DeriveSealPublicKey(ownerSeed)
	if err != nil {
		t.Fatal(err)
	}
	archive := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic:         otherWords,
		SealToPublicKeys: [][]byte{ownerSealKey},
		Bundle:           anEmptyBundle(),
	})

	restoring := aFreshMachine(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    sealTestMnemonic,
	})
	w := httptest.NewRecorder()
	restoring.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a seed mark the words do not reproduce answered %d %q, want code %q",
			w.Code, w.Body.String(), recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, w.Body.String(), "these words do not match this backup")
}

// A seed-marked archive whose mark was made with other words, activated with
// the right phrase, cannot be told from one that is not this person's. Wrong
// words are by far the common case, so it answers as the words rather than
// claiming the archive was replaced.
func TestAnArchiveMarkedWithOtherWordsOpenedWithTheRightPhraseIsAnsweredAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	ownerPhraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	ownerSealKey, err := backup.DeriveSealPublicKey(ownerPhraseSeed)
	if err != nil {
		t.Fatal(err)
	}
	swapped := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic:         otherWords,
		SealToPublicKeys: [][]byte{ownerSealKey},
		Bundle:           anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, swapped)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a seed-marked archive with other words answered %d %q, want code %q",
			code, body, recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "these words do not match this backup")
	aSentenceIsKept(t, body, "either the words are wrong or the backup is not this person's")
}

// A phrase of the wrong length is a phrase that does not open the archive, so
// it keeps the words code.
func TestAWrongLengthPhraseAtActivationKeepsTheWordsCode(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic, writer)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	elevenWords := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	code, body := activateThroughTheRoute(t, restoring, sess.ID, elevenWords, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a phrase of the wrong length answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "a recovery phrase is 12 or 24 words, got 11")
	if n := strings.Count(body, "those words do not open this archive"); n != 1 {
		t.Fatalf("the words sentence appears %d times in %q, want once", n, body)
	}
}

// A wrong passphrase on an archive that needs two factors is a second factor
// that did not open it. It carries the words code, as it did before the
// activation refusals were split apart.
func TestAWrongPassphraseOnATwoFactorArchiveKeepsTheWordsCode(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	twoFactor := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic:   sealTestMnemonic,
		Passphrase: "the right second factor",
		Bundle:     anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, twoFactor)

	code, body := activateThroughTheRouteWithPassphrase(t, restoring, sess.ID,
		sealTestMnemonic, "not the second factor", writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("a wrong passphrase answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "the passphrase did not open the second layer")
}

// A machine-signed archive whose body was altered fails its signature, which
// is still the archive-replaced refusal because the words are not in doubt.
func TestAMachineSignedArchiveWithAnAlteredBodyKeepsTheArchiveReplacedCode(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	altered, err := backup.DecodeArchive(original)
	if err != nil {
		t.Fatal(err)
	}
	if len(altered.Ciphertext) == 0 {
		t.Fatal("the archive has no body to alter")
	}
	altered.Ciphertext[0] ^= 0xff
	changed, err := backup.EncodeArchive(altered)
	if err != nil {
		t.Fatal(err)
	}
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, changed)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveReplaced {
		t.Fatalf("an archive whose body was altered answered %d %q, want code %q", code, body,
			backup.CodeArchiveReplaced)
	}
	aSentenceIsKept(t, body, "signature does not match its contents")
}

// An archive that does not say who wrote it is refused for that, not as if the
// recovery words were wrong.
func TestAnArchiveWithNoWriterIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	unattributed := anArchiveMadeForARefusal(t, backup.ExportRequest{
		BIP39Seed: phraseSeed,
		Bundle:    anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, unattributed)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveUnattributed {
		t.Fatalf("an archive that says nothing about its writer answered %d %q, want code %q",
			code, body, backup.CodeArchiveUnattributed)
	}
	aSentenceIsKept(t, body, "does not say who wrote it")
}

// An older archive with no writer's mark, accepted as unattributed, opens
// with the words at activation. Valid but wrong words fail inside the archive
// rather than in a mark, and are still the words refusal.
func TestAnOlderUnattributedArchiveOpenedWithWrongWordsIsAnsweredAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	older := anArchiveMadeForARefusal(t, backup.ExportRequest{
		BIP39Seed: phraseSeed,
		Bundle:    anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, older)

	activate, _ := json.Marshal(map[string]any{
		"mnemonic":            otherWords,
		"accept_unattributed": true,
	})
	w := httptest.NewRecorder()
	restoring.buildRouter().ServeHTTP(w,
		local("POST", "/api/recovery/sessions/"+sess.ID+"/activate", string(activate)))
	if w.Code != http.StatusBadRequest || theCodeIn(w.Body.String()) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("an unattributed archive with valid wrong words answered %d %q, want code %q",
			w.Code, w.Body.String(), recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, w.Body.String(), "those words do not open this archive")
}

// An archive signed by a machine other than the one whose key is expected is
// refused as a writer-key mismatch, not as a wrong phrase.
func TestAnArchiveFromAnotherMachineIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic, writer)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	_, anotherMachine, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic,
		anotherMachine.Public().(ed25519.PublicKey))
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeWriterKeyMismatch {
		t.Fatalf("an archive from another machine answered %d %q, want code %q", code, body,
			backup.CodeWriterKeyMismatch)
	}
	aSentenceIsKept(t, body, "signed by a different machine")
}

// An incremental backup holds only what changed and cannot be restored on its
// own. That is a refusal of the archive, not of the words.
func TestAnIncrementalArchiveIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	original := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)

	incremental := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic:     sealTestMnemonic,
		SnapshotType: backup.SnapshotDelta,
		Bundle:       anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, incremental)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeIncrementalBackup {
		t.Fatalf("an incremental archive answered %d %q, want code %q", code, body,
			recovery.CodeIncrementalBackup)
	}
	aSentenceIsKept(t, body, "cannot be restored on its own")
}

// The words that really are wrong are still answered as the words refusal, so
// the fix does not turn a retyped phrase into some other refusal.
func TestTheWrongWordsAreStillAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	machine, ownerSeed := anOwnedMachine(t)
	archive := aScheduledArchive(t, machine, ownerSeed)
	writer := writerOf(t, machine)

	restoring := aFreshMachine(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic, writer)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	code, body := activateThroughTheRoute(t, restoring, sess.ID, otherWords, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("wrong words answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "those words do not open this archive")
}
