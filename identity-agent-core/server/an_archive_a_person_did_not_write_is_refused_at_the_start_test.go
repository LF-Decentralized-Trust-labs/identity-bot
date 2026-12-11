package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// strangerMnemonic is another person's recovery words.
const strangerMnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"

// startsThroughTheRoute posts archive to the start route of a fresh person's
// device with the words given, as a client does, and answers what it said.
func startsThroughTheRoute(t *testing.T, archive []byte, mnemonic string) *httptest.ResponseRecorder {
	t.Helper()
	fresh := aFreshPersonsDevice(t)
	body, _ := json.Marshal(map[string]any{
		"archive_b64": base64.StdEncoding.EncodeToString(archive),
		"mnemonic":    mnemonic,
	})
	w := httptest.NewRecorder()
	fresh.buildRouter().ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	return w
}

// whatTheArchiveCarries is what archive carries, opened with the words that
// open it: the sections a forger starts from, since they choose every one.
func whatTheArchiveCarries(t *testing.T, archive []byte, mnemonic string) (*backup.PayloadBundle, *backup.Manifest) {
	t.Helper()
	bundle, manifest, err := backup.OpenArchive(archive, backup.OpenRequest{Mnemonic: mnemonic})
	if err != nil {
		t.Fatal(err)
	}
	return bundle, manifest
}

// withoutTheRootSeed is bundle with its root_seed section taken out.
func withoutTheRootSeed(bundle *backup.PayloadBundle) *backup.PayloadBundle {
	out := &backup.PayloadBundle{Sections: map[string][]byte{}}
	for _, sec := range bundle.Ordered {
		if sec.Name == "root_seed" {
			continue
		}
		out.Ordered = append(out.Ordered, sec)
		out.Sections[sec.Name] = sec.Data
	}
	return out
}

// sealedToThePerson writes bundle as an archive of the identity st holds,
// sealed to the public sealing key the person's words make, and signed by
// signer. Sealing needs only that public key, which anybody may hold.
func sealedToThePerson(t *testing.T, st store.Store, bundle *backup.PayloadBundle, tiers []string, signer backup.ArchiveSigner) []byte {
	t.Helper()
	words, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := backup.DeriveSealPublicKey(words)
	if err != nil {
		t.Fatal(err)
	}
	res, err := (&backup.Collector{Store: st}).CreateArchive(backup.CollectOptions{Tiers: tiers}, backup.ExportRequest{
		Tiers: tiers, Bundle: bundle, SnapshotType: backup.SnapshotFull,
		SealToPublicKeys: [][]byte{pub}, ArchiveSigner: signer,
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.Bytes
}

// aStoreHolding is a store holding identity and its key log events, and
// nothing else: what somebody who copied them keeps.
func aStoreHolding(t *testing.T, identity store.IdentityState, events []store.EventRecord) store.Store {
	t.Helper()
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if err := store.RecordAFixtureIdentity(st, identity); err != nil {
		t.Fatal(err)
	}
	for _, ev := range events {
		if err := st.SaveEvent(ev); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

// A key the person has rotated away signs no archive a restore by their words
// takes.
//
// Somebody holds the private key of generation 0, and not the root seed: a
// key that leaked is what a rotation is for. The person rotates to
// generation 1. The holder of generation 0 then writes an archive of their
// own choosing: the identity's key log cut off where generation 0 was in
// force, signed at its tip with that key, and sealed to the person's public
// sealing key. The words open it, the log verifies as the identity's, the
// signature checks at its place, and the words' seed makes the key that
// signed. What the holder of a rotated-away key cannot put in it is the root
// seed, which every archive a person's device writes carries, so that is what
// a person's restore asks for (ADR-029 Amendment 14, decision 5).
//
// A genuine archive made before the rotation carries the seed, and starts.
func TestAnArchiveSignedByAKeyRotatedAwayIsRefusedAtTheStart(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	person := aPersonsOwnIdentity(t)
	aid := person.thisIdentityAgentsIdentifier()
	words, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	keyAt := func(gen int) []byte {
		seed, err := backup.DerivePairwiseSeed(words, 0, gen)
		if err != nil {
			t.Fatal(err)
		}
		return seed
	}

	// Before the rotation: the person's own archive, and what somebody who
	// took generation 0's key also took: the key log and the identity as
	// they stood.
	genuine := aPersonsArchive(t, person)
	identityThen, err := person.DataStore.GetIdentity()
	if err != nil || identityThen == nil {
		t.Fatalf("the identity cannot be read: %v", err)
	}
	logThen, err := person.DataStore.GetEvents(aid)
	if err != nil || len(logThen) == 0 {
		t.Fatalf("the key log cannot be read: %v", err)
	}
	stolen := keyAt(0)

	// The person rotates generation 0 away.
	body, _ := json.Marshal(map[string]any{"name": aid,
		"new_public_key": verkeyOf(keyAt(1)), "new_next_public_key": verkeyOf(keyAt(2))})
	w := httptest.NewRecorder()
	person.handleRotation(w, ownerRequest(http.MethodPost, "/api/rotation", bytes.NewReader(body), person))
	if w.Code != http.StatusOK {
		t.Fatalf("the person's rotation: %d %s", w.Code, w.Body)
	}
	if now, _ := person.DataStore.GetIdentity(); now == nil || now.KeyGeneration != 1 {
		t.Fatalf("the person did not rotate to generation 1: %+v", now)
	}

	// The forgery: contents the holder of generation 0 chose, the log cut
	// off at generation 0, signed with the stolen key at the log's tip.
	template, manifest := whatTheArchiveCarries(t, genuine, sealTestMnemonic)
	cut := aStoreHolding(t, *identityThen, logThen)
	forged := sealedToThePerson(t, cut, withoutTheRootSeed(template), manifest.Tiers, backup.LogSigner{
		Store:  cut,
		OwnKey: func() ([]byte, error) { return append([]byte(nil), stolen...), nil },
	})
	// The forgery passes every check the archive itself carries, so the
	// refusal below is the restore's and nothing earlier.
	opened, err := backup.OpenSigned(forged, backup.OpenRequest{Mnemonic: sealTestMnemonic})
	if err != nil {
		t.Fatalf("the forgery does not open as a signed archive, so the test proves nothing: %v", err)
	}
	if opened.SignedBy != verkeyOf(stolen) {
		t.Fatalf("the forgery is signed by %s, not by the rotated-away key", opened.SignedBy)
	}

	if w := startsThroughTheRoute(t, forged, sealTestMnemonic); w.Code == http.StatusCreated ||
		codeOfTheAnswer(w) != recovery.CodeSeedDoesNotMakeThisKey {
		t.Fatalf("an archive a rotated-away key signed was not refused at the start by %q: %d %s",
			recovery.CodeSeedDoesNotMakeThisKey, w.Code, w.Body)
	}

	// The person's own archive from before the rotation still starts: its
	// seed is the words', and the rotation after it is the seed's own.
	if w := startsThroughTheRoute(t, genuine, sealTestMnemonic); w.Code != http.StatusCreated {
		t.Fatalf("the person's own archive from before the rotation was refused: %d %s", w.Code, w.Body)
	}
}

// A stranger's own archive, validly signed by the stranger's identity and
// carrying the stranger's own key log and root seed, sealed to the person's
// public sealing key, is refused at the start of a restore by the person's
// words, through the route a client uses. The person's words open it: sealing
// needs only a public key. Everything in it is self-consistent: it is not the
// person's identity. Carrying a seed the words do not make, it reads as a
// machine's archive, which the words never restore; carrying none, the words'
// seed does not make the stranger's key.
func TestAStrangersOwnArchiveSealedToThePersonIsRefusedAtTheStart(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	stranger := aPersonsOwnIdentityFrom(t, strangerMnemonic)
	theirs := aPersonsArchive(t, stranger)
	bundle, manifest := whatTheArchiveCarries(t, theirs, strangerMnemonic)
	if len(bundle.Sections["root_seed"]) == 0 {
		t.Fatal("the stranger's archive carries no root seed, so the test is not of a self-consistent archive")
	}

	for name, c := range map[string]struct {
		carried *backup.PayloadBundle
		code    string
	}{
		"carrying the stranger's root seed": {bundle, recovery.CodeTheOwnersApproveThisRestore},
		"carrying no root seed":             {withoutTheRootSeed(bundle), recovery.CodeSeedDoesNotMakeThisKey},
	} {
		archive := sealedToThePerson(t, stranger.DataStore, c.carried, manifest.Tiers, stranger.archiveSigner())
		if _, err := backup.OpenSigned(archive, backup.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
			t.Fatalf("%s: the person's words do not open the stranger's archive as a signed one, so the "+
				"test proves nothing: %v", name, err)
		}
		if w := startsThroughTheRoute(t, archive, sealTestMnemonic); w.Code == http.StatusCreated ||
			codeOfTheAnswer(w) != c.code {
			t.Errorf("%s: a stranger's archive sealed to the person was not refused at the start by %q: %d %s",
				name, c.code, w.Code, w.Body)
		}
	}
}
