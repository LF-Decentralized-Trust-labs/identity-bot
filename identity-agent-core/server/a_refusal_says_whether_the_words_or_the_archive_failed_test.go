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

// activateWith finishes a recovery through the route a client uses, with
// exactly the body given.
func activateWith(t *testing.T, s *CoreServer, id string, body map[string]any) (int, string) {
	t.Helper()
	raw, _ := json.Marshal(body)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/sessions/"+id+"/activate", string(raw)))
	return w.Code, w.Body.String()
}

// theWordsAreNotBlamed fails when a refusal that is about the archive still
// says the words did not open it, whatever code it carries: a screen showing
// the sentence would ask for words that were right.
func theWordsAreNotBlamed(t *testing.T, body string) {
	t.Helper()
	if strings.Contains(body, "those words do not open this archive") {
		t.Fatalf("a refusal of the archive itself still blames the words: %s", body)
	}
}

// anArchiveWithItsHeaderChanged is the archive with one cleartext header field
// edited and nothing else touched, as somebody able to write to a destination
// could leave it. Its mark was made over the header as it was.
func anArchiveWithItsHeaderChanged(t *testing.T, archive []byte) []byte {
	t.Helper()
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

// sharesThatAreNotTheHolders is enough shares for aSplitAcrossHolders, none of
// which is what its holder was given.
func sharesThatAreNotTheHolders() map[string]string {
	notAShare := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	return map[string]string{"EHolder0": notAShare, "EHolder1": notAShare}
}

// aWaitingRecoveryHolding starts a recovery from a person's own
// archive and then puts another archive in the waiting session, which is the
// only way an archive the start route would refuse reaches activation.
func aWaitingRecoveryHolding(t *testing.T, stored func(ownerPhraseSeed []byte) []byte) (restoring *CoreServer, id string, writer []byte) {
	t.Helper()
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	writer = writerOf(t, person)
	restoring = aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic, writer)
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, stored(phraseSeed))
	return restoring, sess.ID, writer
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

// aMachineSignedArchiveForTheWords is an archive signed by a machine's backup
// key and sealed to the key the person's words (sealTestMnemonic) make, as a
// destination able to swap archives could put in place of theirs, and that
// machine's key.
func aMachineSignedArchiveForTheWords(t *testing.T) ([]byte, ed25519.PublicKey) {
	t.Helper()
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	sealKey, err := backup.DeriveSealPublicKey(phraseSeed)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return anArchiveMadeForARefusal(t, backup.ExportRequest{
		SealToPublicKeys: [][]byte{sealKey}, MachineSigningKey: key, Bundle: anEmptyBundle(),
	}), pub
}

// An archive sealed to this person's public key and marked with other words is
// what a destination able to swap archives can make. The right words open its
// slot, so the words are proved and it is the archive that is wrong: the check
// and the start of a recovery both say it was replaced, and neither asks for
// the words again.
func TestAnArchiveMarkedWithOtherWordsThatTheRightWordsOpenIsRefusedAsReplaced(t *testing.T) {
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

	restoring := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    sealTestMnemonic,
	})
	for _, route := range []string{"/api/recovery/start", "/api/recovery/verify"} {
		w := httptest.NewRecorder()
		restoring.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != backup.CodeArchiveReplaced {
			t.Fatalf("%s: an archive marked with other words answered %d %q, want code %q",
				route, w.Code, w.Body.String(), backup.CodeArchiveReplaced)
		}
		aSentenceIsKept(t, w.Body.String(), "these words open this backup, but its mark of who wrote it was not made with them")
		theWordsAreNotBlamed(t, w.Body.String())
	}
}

// The same archive, put in place of the one a waiting recovery stored and
// activated with the right phrase, is answered the same way.
func TestAStoredArchiveSwappedForOneMarkedWithOtherWordsIsAnsweredAsReplaced(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	restoring, id, writer := aWaitingRecoveryHolding(t, func(phraseSeed []byte) []byte {
		ownerSealKey, err := backup.DeriveSealPublicKey(phraseSeed)
		if err != nil {
			t.Fatal(err)
		}
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic:         otherWords,
			SealToPublicKeys: [][]byte{ownerSealKey},
			Bundle:           anEmptyBundle(),
		})
	})

	code, body := activateThroughTheRoute(t, restoring, id, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveReplaced {
		t.Fatalf("a swapped archive marked with other words answered %d %q, want code %q",
			code, body, backup.CodeArchiveReplaced)
	}
	aSentenceIsKept(t, body, "it may have been replaced or altered")
	theWordsAreNotBlamed(t, body)
}

// A person's own archive, marked with their words and then altered, is opened
// by those words through its key slot. That is an altered archive, not a
// mistyped phrase, on all three routes.
func TestAPersonsOwnSeedMarkedArchiveThatWasAlteredIsAnsweredAsReplaced(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	altered := anArchiveWithItsHeaderChanged(t, anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic: sealTestMnemonic,
		Bundle:   anEmptyBundle(),
	}))

	fresh := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(altered),
		"mnemonic":    sealTestMnemonic,
	})
	for _, route := range []string{"/api/recovery/start", "/api/recovery/verify"} {
		w := httptest.NewRecorder()
		fresh.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != backup.CodeArchiveReplaced {
			t.Fatalf("%s: an altered archive of the person's own answered %d %q, want code %q",
				route, w.Code, w.Body.String(), backup.CodeArchiveReplaced)
		}
	}

	restoring, id, writer := aWaitingRecoveryHolding(t, func([]byte) []byte { return altered })
	code, answer := activateThroughTheRoute(t, restoring, id, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(answer) != backup.CodeArchiveReplaced {
		t.Fatalf("an altered archive of the person's own answered %d %q, want code %q",
			code, answer, backup.CodeArchiveReplaced)
	}
	theWordsAreNotBlamed(t, answer)
}

// The ordinary mistake: a person's own archive, marked with their words, and a
// phrase that is valid and not theirs. Nothing those words give opens it, so
// it is the words refusal on all three routes, said once.
func TestAPersonsOwnSeedMarkedArchiveWithOtherWordsIsAnsweredAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	own := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic: sealTestMnemonic,
		Bundle:   anEmptyBundle(),
	})

	fresh := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(own),
		"mnemonic":    otherWords,
	})
	for _, route := range []string{"/api/recovery/start", "/api/recovery/verify"} {
		w := httptest.NewRecorder()
		fresh.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != recovery.CodeWordsDoNotOpen {
			t.Fatalf("%s: other words on a person's own archive answered %d %q, want code %q",
				route, w.Code, w.Body.String(), recovery.CodeWordsDoNotOpen)
		}
		aSentenceIsKept(t, w.Body.String(), "either the words are wrong or the backup is not this person's")
	}

	restoring, id, writer := aWaitingRecoveryHolding(t, func([]byte) []byte { return own })
	code, answer := activateThroughTheRoute(t, restoring, id, otherWords, writer)
	if code != http.StatusBadRequest || theCodeIn(answer) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("other words on a person's own archive answered %d %q, want code %q",
			code, answer, recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, answer, "these words do not match this backup")
	// The mark's own sentence already says it is the words.
	theWordsAreNotBlamed(t, answer)
}

// A phrase of the wrong length is not a recovery phrase at all. It is still
// answered as the words, once, and carries the code that tells a mistyped
// phrase apart from a phrase that is valid and is not this identity's.
func TestAWrongLengthPhraseAtActivationSaysItIsNotAPhrase(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	archive := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic, writer)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	elevenWords := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	code, body := activateThroughTheRoute(t, restoring, sess.ID, elevenWords, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeNotARecoveryPhrase {
		t.Fatalf("a phrase of the wrong length answered %d %q, want code %q", code, body,
			recovery.CodeNotARecoveryPhrase)
	}
	aSentenceIsKept(t, body, "a recovery phrase is 24 words, got 11")
	if n := strings.Count(body, "those words do not open this archive"); n != 1 {
		t.Fatalf("the words sentence appears %d times in %q, want once", n, body)
	}
}

// A wrong passphrase on an archive that needs two factors is refused after the
// words have opened a key slot, so the words are proved. It carries its own
// code and does not ask for the words.
func TestAWrongPassphraseOnATwoFactorArchiveIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	restoring, id, writer := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic:   sealTestMnemonic,
			Passphrase: "the right second factor",
			Bundle:     anEmptyBundle(),
		})
	})

	code, body := activateThroughTheRouteWithPassphrase(t, restoring, id,
		sealTestMnemonic, "not the second factor", writer)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodePassphraseDidNotOpen {
		t.Fatalf("a wrong passphrase answered %d %q, want code %q", code, body,
			backup.CodePassphraseDidNotOpen)
	}
	aSentenceIsKept(t, body, "the passphrase did not open the second layer")
	theWordsAreNotBlamed(t, body)
}

// The same archive with no passphrase given asks for one, and not for the
// words.
func TestATwoFactorArchiveWithNoPassphraseAtActivationIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	restoring, id, writer := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic:   sealTestMnemonic,
			Passphrase: "the right second factor",
			Bundle:     anEmptyBundle(),
		})
	})

	code, body := activateThroughTheRoute(t, restoring, id, sealTestMnemonic, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodePassphraseRequired {
		t.Fatalf("a two-factor archive with no passphrase answered %d %q, want code %q", code, body,
			backup.CodePassphraseRequired)
	}
	aSentenceIsKept(t, body, "requires a passphrase as well as a key")
	theWordsAreNotBlamed(t, body)
}

// An archive split across holders, with the right words and too few shares,
// says how many it needs. With enough shares that do not open it, it says a
// holder returned something that is not its share. Neither asks for the words,
// which opened the envelope in both.
func TestASplitArchiveAtActivationIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	restoring, id, writer := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic: sealTestMnemonic,
			Split:    aSplitAcrossHolders(t),
			Bundle:   anEmptyBundle(),
		})
	})
	writerB64 := base64.StdEncoding.EncodeToString(writer)

	code, body := activateWith(t, restoring, id, map[string]any{
		"mnemonic": sealTestMnemonic, "expected_writer_key_b64": writerB64})
	if code != http.StatusConflict || theCodeIn(body) != backup.CodeNeedsShares {
		t.Fatalf("a split archive with no shares answered %d %q, want code %q", code, body,
			backup.CodeNeedsShares)
	}
	theWordsAreNotBlamed(t, body)

	code, body = activateWith(t, restoring, id, map[string]any{
		"mnemonic": sealTestMnemonic, "expected_writer_key_b64": writerB64,
		"shares_b64": sharesThatAreNotTheHolders()})
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeSharesDoNotOpen {
		t.Fatalf("enough shares that do not open the archive answered %d %q, want code %q", code, body,
			backup.CodeSharesDoNotOpen)
	}
	aSentenceIsKept(t, body, "at least one holder returned something that is not its share")
	theWordsAreNotBlamed(t, body)
}

// A machine-signed archive finished with no writer key, on a device that has
// no record of the identity's machines, says that, and not that the words were
// wrong. Nothing was changed in the session: the finishing request left out
// what the starting one supplied.
func TestAFinishingRequestWithNoWriterKeyIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, aPersonsArchive(t, person), sealTestMnemonic, writerOf(t, person))
	signed, _ := aMachineSignedArchiveForTheWords(t)
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, signed)

	code, body := activateWith(t, restoring, sess.ID, map[string]any{"mnemonic": sealTestMnemonic})
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeNoRecordOfItsMachines {
		t.Fatalf("a finishing request with no writer key answered %d %q, want code %q", code, body,
			backup.CodeNoRecordOfItsMachines)
	}
	aSentenceIsKept(t, body, "no record of which machines")
	theWordsAreNotBlamed(t, body)
}

// A machine-signed archive whose body was altered fails its signature, which
// is still the archive-replaced refusal because the words are not in doubt.
func TestAMachineSignedArchiveWithAnAlteredBodyKeepsTheArchiveReplacedCode(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, aPersonsArchive(t, person), sealTestMnemonic, writerOf(t, person))

	signed, writer := aMachineSignedArchiveForTheWords(t)
	altered, err := backup.DecodeArchive(signed)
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
	theWordsAreNotBlamed(t, body)
}

// An archive that does not say who wrote it is refused for that, not as if the
// recovery words were wrong.
func TestAnArchiveWithNoWriterIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restoring := aFreshPersonsDevice(t)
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
	theWordsAreNotBlamed(t, body)
}

// The ordinary way this is met, with nothing changed in storage: the request
// that starts a recovery accepts an archive that does not say who wrote it,
// and the request that finishes it leaves that out. The words were right, and
// the answer says what is missing.
func TestAFinishingRequestThatLeavesOutAcceptUnattributedIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	marked, err := backup.DecodeArchive(aPersonsArchive(t, person))
	if err != nil {
		t.Fatal(err)
	}
	// As an archive written before archives carried a mark.
	marked.Manifest.WrittenBy = ""
	marked.Manifest.AuthTagB64 = ""
	marked.Manifest.WriterKeyB64 = ""
	older, err := backup.EncodeArchive(marked)
	if err != nil {
		t.Fatal(err)
	}

	restoring := aFreshPersonsDevice(t)
	start, _ := json.Marshal(map[string]any{
		"archive_b64":         base64.StdEncoding.EncodeToString(older),
		"mnemonic":            sealTestMnemonic,
		"accept_unattributed": true,
	})
	w := httptest.NewRecorder()
	restoring.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(start)))
	if w.Code != http.StatusCreated {
		t.Fatalf("start answered %d: %s", w.Code, w.Body)
	}
	var sess recovery.Session
	if err := json.Unmarshal(w.Body.Bytes(), &sess); err != nil {
		t.Fatal(err)
	}
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	code, body := activateWith(t, restoring, sess.ID, map[string]any{"mnemonic": sealTestMnemonic})
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveUnattributed {
		t.Fatalf("a finishing request that left out accept_unattributed answered %d %q, want code %q",
			code, body, backup.CodeArchiveUnattributed)
	}
	aSentenceIsKept(t, body, "does not say who wrote it")
	theWordsAreNotBlamed(t, body)
}

// An older archive with no writer's mark, accepted as unattributed, opens
// with the words at activation. Valid but wrong words fail inside the archive
// rather than in a mark, and are still the words refusal.
func TestAnOlderUnattributedArchiveOpenedWithWrongWordsIsAnsweredAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restoring := aFreshPersonsDevice(t)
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
	person := aPersonsOwnIdentity(t)
	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, aPersonsArchive(t, person), sealTestMnemonic, writerOf(t, person))
	signed, _ := aMachineSignedArchiveForTheWords(t)
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, signed)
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
	theWordsAreNotBlamed(t, body)
}

// An incremental backup holds only what changed and cannot be restored on its
// own. That is a refusal of the archive, not of the words.
func TestAnIncrementalArchiveIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restoring := aFreshPersonsDevice(t)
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
	theWordsAreNotBlamed(t, body)
}

// The words that really are wrong are still answered as the words refusal, so
// the fix does not turn a retyped phrase into some other refusal.
func TestTheWrongWordsAreStillAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	archive := aPersonsArchive(t, person)
	writer := writerOf(t, person)

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic, writer)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	code, body := activateThroughTheRoute(t, restoring, sess.ID, otherWords, writer)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("wrong words answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "these words do not match this backup")
}
