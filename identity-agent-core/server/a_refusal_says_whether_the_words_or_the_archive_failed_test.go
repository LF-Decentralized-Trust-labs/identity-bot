package server

import (
	"crypto/ed25519"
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
// with the archive the starting request names.
func startARecoveryForACodeTest(t *testing.T, s *CoreServer, archive []byte, mnemonic string) recovery.Session {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    mnemonic,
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
func activateThroughTheRoute(t *testing.T, s *CoreServer, id, mnemonic string) (int, string) {
	t.Helper()
	return activateThroughTheRouteWithPassphrase(t, s, id, mnemonic, "")
}

// activateThroughTheRouteWithPassphrase does the same for an archive that has
// a second factor.
func activateThroughTheRouteWithPassphrase(t *testing.T, s *CoreServer, id, mnemonic, passphrase string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"mnemonic":   mnemonic,
		"passphrase": passphrase,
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
// could leave it. Its identity signed the header as it was.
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
func aWaitingRecoveryHolding(t *testing.T, stored func(ownerPhraseSeed []byte) []byte) (restoring *CoreServer, id string) {
	t.Helper()
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	restoring = aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, stored(phraseSeed))
	return restoring, sess.ID
}

// anArchiveMadeForARefusal is an archive assembled only to be refused at
// activation: of a real identity, founded with the keys the person's words
// (sealTestMnemonic) derive, and signed by it as every archive is, so the
// refusal that answers is the one the test means.
func anArchiveMadeForARefusal(t *testing.T, req backup.ExportRequest) []byte {
	t.Helper()
	return aSignedArchiveBuiltHere(t, req)
}

// anArchiveNoIdentitySigned is an archive sealed to the key the person's
// words (sealTestMnemonic) make, which those words open, and signed by no
// identity: what anybody who knows that public key can write, and a
// destination able to swap archives can put in place of theirs.
func anArchiveNoIdentitySigned(t *testing.T) []byte {
	t.Helper()
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	sealKey, err := backup.DeriveSealPublicKey(phraseSeed)
	if err != nil {
		t.Fatal(err)
	}
	return anArchiveBuiltHere(t, backup.ExportRequest{
		Mnemonic: otherWords, SealToPublicKeys: [][]byte{sealKey}, Bundle: anEmptyBundle(),
	})
}

// An archive sealed to this person's public key by somebody else is what a
// destination able to swap archives can make. The right words open its slot,
// and its identity did not sign it: the check and the start of a recovery
// both say so, and neither asks for the words again.
func TestAnArchiveSomebodyElseSealedToThePersonsKeyIsRefusedAsNotSigned(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	archive := anArchiveNoIdentitySigned(t)

	restoring := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    sealTestMnemonic,
	})
	for _, route := range []string{"/api/recovery/start", "/api/recovery/verify"} {
		w := httptest.NewRecorder()
		restoring.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != backup.CodeArchiveNotSigned {
			t.Fatalf("%s: an archive its identity did not sign answered %d %q, want code %q",
				route, w.Code, w.Body.String(), backup.CodeArchiveNotSigned)
		}
		aSentenceIsKept(t, w.Body.String(), "this backup does not carry its identity's signature")
		theWordsAreNotBlamed(t, w.Body.String())
	}
}

// The same archive, put in place of the one a waiting recovery stored and
// activated with the right phrase, is answered the same way.
func TestAStoredArchiveSwappedForOneItsIdentityDidNotSignIsAnsweredAsNotSigned(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte { return anArchiveNoIdentitySigned(t) })

	code, body := activateThroughTheRoute(t, restoring, id, sealTestMnemonic)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveNotSigned {
		t.Fatalf("a swapped archive its identity did not sign answered %d %q, want code %q",
			code, body, backup.CodeArchiveNotSigned)
	}
	aSentenceIsKept(t, body, "this backup does not carry its identity's signature")
	theWordsAreNotBlamed(t, body)
}

// A person's own archive, signed by their identity and then altered, is opened
// by their words through its key slot, and the signature no longer checks.
// That is an altered archive, not a mistyped phrase, on all three routes.
func TestAPersonsOwnArchiveThatWasAlteredIsAnsweredAsASignatureThatDoesNotCheck(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	altered := anArchiveWithItsHeaderChanged(t, anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic: sealTestMnemonic,
	}))

	fresh := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(altered),
		"mnemonic":    sealTestMnemonic,
	})
	for _, route := range []string{"/api/recovery/start", "/api/recovery/verify"} {
		w := httptest.NewRecorder()
		fresh.buildRouter().ServeHTTP(w, local("POST", route, string(body)))
		if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != backup.CodeIdentitySignatureInvalid {
			t.Fatalf("%s: an altered archive of the person's own answered %d %q, want code %q",
				route, w.Code, w.Body.String(), backup.CodeIdentitySignatureInvalid)
		}
		theWordsAreNotBlamed(t, w.Body.String())
	}

	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte { return altered })
	code, answer := activateThroughTheRoute(t, restoring, id, sealTestMnemonic)
	if code != http.StatusBadRequest || theCodeIn(answer) != backup.CodeIdentitySignatureInvalid {
		t.Fatalf("an altered archive of the person's own answered %d %q, want code %q",
			code, answer, backup.CodeIdentitySignatureInvalid)
	}
	theWordsAreNotBlamed(t, answer)
}

// The ordinary mistake: a person's own archive, signed by their identity, and
// a phrase that is valid and not theirs. Nothing those words give opens it, so
// it is the words refusal on all three routes, said once.
func TestAPersonsOwnArchiveWithOtherWordsIsAnsweredAsTheWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	own := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic: sealTestMnemonic,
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
		aSentenceIsKept(t, w.Body.String(), "those words do not open this backup")
	}

	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte { return own })
	code, answer := activateThroughTheRoute(t, restoring, id, otherWords)
	if code != http.StatusBadRequest || theCodeIn(answer) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("other words on a person's own archive answered %d %q, want code %q",
			code, answer, recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, answer, "those words do not open this backup")
}

// A phrase of the wrong length is not a recovery phrase at all. It is still
// answered as the words, once, and carries the code that tells a mistyped
// phrase apart from a phrase that is valid and is not this identity's.
func TestAWrongLengthPhraseAtActivationSaysItIsNotAPhrase(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	archive := aPersonsArchive(t, person)

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	elevenWords := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	code, body := activateThroughTheRoute(t, restoring, sess.ID, elevenWords)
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
	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic:   sealTestMnemonic,
			Passphrase: "the right second factor",
		})
	})

	code, body := activateThroughTheRouteWithPassphrase(t, restoring, id,
		sealTestMnemonic, "not the second factor")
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
	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic:   sealTestMnemonic,
			Passphrase: "the right second factor",
		})
	})

	code, body := activateThroughTheRoute(t, restoring, id, sealTestMnemonic)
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
	restoring, id := aWaitingRecoveryHolding(t, func([]byte) []byte {
		return anArchiveMadeForARefusal(t, backup.ExportRequest{
			Mnemonic: sealTestMnemonic,
			Split:    aSplitAcrossHolders(t),
		})
	})
	code, body := activateWith(t, restoring, id, map[string]any{
		"mnemonic": sealTestMnemonic})
	if code != http.StatusConflict || theCodeIn(body) != backup.CodeNeedsShares {
		t.Fatalf("a split archive with no shares answered %d %q, want code %q", code, body,
			backup.CodeNeedsShares)
	}
	theWordsAreNotBlamed(t, body)

	code, body = activateWith(t, restoring, id, map[string]any{
		"mnemonic": sealTestMnemonic, "shares_b64": sharesThatAreNotTheHolders()})
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeSharesDoNotOpen {
		t.Fatalf("enough shares that do not open the archive answered %d %q, want code %q", code, body,
			backup.CodeSharesDoNotOpen)
	}
	aSentenceIsKept(t, body, "at least one holder returned something that is not its share")
	theWordsAreNotBlamed(t, body)
}

// An archive whose body was altered after its identity signed it is refused
// for that, before the words are tried against it, so the words are not in
// doubt.
func TestAnArchiveWithAnAlteredBodyIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)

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

	for _, words := range []string{sealTestMnemonic, otherWords} {
		code, body := activateThroughTheRoute(t, restoring, sess.ID, words)
		if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeCiphertextMismatch {
			t.Fatalf("an archive whose body was altered answered %d %q, want code %q", code, body,
				backup.CodeCiphertextMismatch)
		}
		aSentenceIsKept(t, body, "the archive's ciphertext is not the one its header names")
		theWordsAreNotBlamed(t, body)
	}
}

// An archive its identity did not sign is refused for that, not as if the
// recovery words were wrong.
func TestAnArchiveItsIdentityDidNotSignIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)

	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	notSigned := anArchiveBuiltHere(t, backup.ExportRequest{
		BIP39Seed: phraseSeed,
		Bundle:    anEmptyBundle(),
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, notSigned)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic)
	if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveNotSigned {
		t.Fatalf("an archive its identity did not sign answered %d %q, want code %q",
			code, body, backup.CodeArchiveNotSigned)
	}
	aSentenceIsKept(t, body, "this backup does not carry its identity's signature")
	theWordsAreNotBlamed(t, body)
}

// A request may still carry what a restore once took to open an archive that
// did not say who wrote it. Nothing reads it: a person's own archive with its
// identity's signature taken off is refused as not signed when a recovery is
// checked, started and finished, whatever the request says and whatever
// words come with it.
func TestNoRequestOpensAnArchiveItsIdentityDidNotSign(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)
	stripped, err := backup.DecodeArchive(original)
	if err != nil {
		t.Fatal(err)
	}
	stripped.Manifest.IdentitySigs = nil
	notSigned, err := backup.EncodeArchive(stripped)
	if err != nil {
		t.Fatal(err)
	}
	passingOver := func(mnemonic string) map[string]any {
		return map[string]any{
			"mnemonic":                mnemonic,
			"accept_unattributed":     true,
			"expected_writer_key_b64": base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize)),
		}
	}

	restoring := aFreshPersonsDevice(t)
	for _, words := range []string{sealTestMnemonic, otherWords} {
		for _, route := range []string{"/api/recovery/verify", "/api/recovery/start"} {
			asked := passingOver(words)
			asked["archive_b64"] = base64.StdEncoding.EncodeToString(notSigned)
			raw, _ := json.Marshal(asked)
			w := httptest.NewRecorder()
			restoring.buildRouter().ServeHTTP(w, local("POST", route, string(raw)))
			if w.Code != http.StatusUnprocessableEntity || theCodeIn(w.Body.String()) != backup.CodeArchiveNotSigned {
				t.Fatalf("%s: an archive its identity did not sign answered %d %q, want code %q",
					route, w.Code, w.Body.String(), backup.CodeArchiveNotSigned)
			}
			theWordsAreNotBlamed(t, w.Body.String())
		}
	}
	theStoreIsEmpty(t, restoring)

	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, notSigned)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }
	for _, words := range []string{sealTestMnemonic, otherWords} {
		code, body := activateWith(t, restoring, sess.ID, passingOver(words))
		if code != http.StatusBadRequest || theCodeIn(body) != backup.CodeArchiveNotSigned {
			t.Fatalf("a finishing request answered %d %q for an archive its identity did not sign, want code %q",
				code, body, backup.CodeArchiveNotSigned)
		}
		aSentenceIsKept(t, body, "this backup does not carry its identity's signature")
		theWordsAreNotBlamed(t, body)
	}
	theStoreIsEmpty(t, restoring)
}

// An incremental backup holds only what changed and cannot be restored on its
// own. That is a refusal of the archive, not of the words.
func TestAnIncrementalArchiveIsNotAnsweredAsWrongWords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	original := aPersonsArchive(t, person)

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, original, sealTestMnemonic)

	incremental := anArchiveMadeForARefusal(t, backup.ExportRequest{
		Mnemonic:     sealTestMnemonic,
		SnapshotType: backup.SnapshotDelta,
	})
	putAnotherArchiveInTheWaitingSession(t, restoring, sess.ID, incremental)

	code, body := activateThroughTheRoute(t, restoring, sess.ID, sealTestMnemonic)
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

	restoring := aFreshPersonsDevice(t)
	sess := startARecoveryForACodeTest(t, restoring, archive, sealTestMnemonic)
	restoring.recoveryService().CancelGate.Now = func() time.Time { return time.Now().Add(96 * time.Hour) }

	code, body := activateThroughTheRoute(t, restoring, sess.ID, otherWords)
	if code != http.StatusBadRequest || theCodeIn(body) != recovery.CodeWordsDoNotOpen {
		t.Fatalf("wrong words answered %d %q, want code %q", code, body,
			recovery.CodeWordsDoNotOpen)
	}
	aSentenceIsKept(t, body, "those words do not open this backup")
}
