package backup

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// An owned machine cannot reopen what it sends, so each archive is checked at
// creation with its content key, on the finished bytes, before that key is
// wiped. Status then reports it verified, says how, and can read green.
func TestAnOwnedMachinesArchiveIsVerifiedAtCreation(t *testing.T) {
	svc, dest := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	cfg.Destinations[0].Elsewhere = true
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var seenKey []byte
	var keyCopy []byte
	beforeTheCheckAtCreation = func(_ []byte, held *atCreation) {
		seenKey = held.bek
		keyCopy = append([]byte(nil), held.bek...)
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	r, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByContentKeyAtCreation || r.VerifiedAt == "" {
		t.Fatalf("not verified at creation: %q %q", r.VerifiedBy, r.VerifiedAt)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.VerifiedBy != VerifiedByContentKeyAtCreation || st.LastVerifiedAt == "" || st.Health != "green" {
		t.Fatalf("status: verified by %q at %q, health %s (%s / %s)",
			st.VerifiedBy, st.LastVerifiedAt, st.Health, st.Protection, st.LocalDisaster)
	}
	if _, _, err := OpenArchive(r.Bytes, OpenRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("the owner's phrase does not open it: %v", err)
	}

	// The content key is wiped, and appears nowhere it could be read back.
	if len(keyCopy) != BEKLen || bytes.Equal(keyCopy, make([]byte, BEKLen)) {
		t.Fatal("the check never saw a content key")
	}
	if !bytes.Equal(seenKey, make([]byte, BEKLen)) {
		t.Fatal("the content key was not wiped after the check")
	}
	statusJSON, _ := json.Marshal(st)
	deltaState, _ := os.ReadFile(filepath.Join(svc.DataDir, "backup_delta_state.json"))
	sent, _ := os.ReadDir(dest)
	var sentBytes []byte
	for _, e := range sent {
		b, _ := os.ReadFile(filepath.Join(dest, e.Name()))
		sentBytes = append(sentBytes, b...)
	}
	forms := keyForms(keyCopy)
	for where, b := range map[string][]byte{
		"the archive": r.Bytes, "what was sent": sentBytes, "the delta state": deltaState,
		"status": statusJSON, "the log": logged.Bytes(),
	} {
		for _, f := range forms {
			if bytes.Contains(b, f) {
				t.Fatalf("the content key is in %s", where)
			}
		}
	}
}

// A body that does not decrypt, or that does not hold what was collected,
// fails the check: nothing is kept and nothing reaches a destination.
func TestAnArchiveThatFailsTheCheckAtCreationGoesNowhere(t *testing.T) {
	for name, spoil := range map[string]func(raw []byte, held *atCreation){
		"ciphertext": func(raw []byte, _ *atCreation) { raw[len(raw)-1] ^= 0xff },
		"a section": func(_ []byte, held *atCreation) {
			for k := range held.collected.Sections {
				held.collected.Sections[k] = append([]byte("not "), held.collected.Sections[k]...)
				return
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			svc, dest := anOwnedService(t)
			beforeTheCheckAtCreation = spoil
			t.Cleanup(func() { beforeTheCheckAtCreation = nil })
			_, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
			if err == nil || !strings.Contains(err.Error(), "not kept") {
				t.Fatalf("a spoiled archive passed: %v", err)
			}
			if entries, _ := os.ReadDir(dest); len(entries) != 0 {
				t.Fatalf("a spoiled archive reached the destination")
			}
		})
	}
}

// The owner's copy is checked the same way.
func TestTheOwnersCopyIsVerifiedAtCreation(t *testing.T) {
	svc, _ := anOwnedService(t)
	r, err := svc.ExportForTheOwnersDevice()
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByContentKeyAtCreation {
		t.Fatalf("the owner's copy was verified by %q", r.VerifiedBy)
	}
}

// An Identity Agent with no owner reopens its archive with its own key, as
// before, and says so.
func TestAnIdentityAgentWithNoOwnerVerifiesWithItsOwnKey(t *testing.T) {
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	cfg.SealToPublicKeysB64 = nil
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	r, err := svc.exportWithReason(testMnemonic, "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByThisDeviceKey || r.VerifiedAtCreation {
		t.Fatalf("verified by %q (at creation %v)", r.VerifiedBy, r.VerifiedAtCreation)
	}
}

// A split archive is verified only once every way to reassemble its key has
// been shown to give back the content key, from the first factor and the
// holders' shares.
func TestASplitArchiveIsVerifiedThroughItsShares(t *testing.T) {
	svc, _ := anOwnedService(t)
	split, _ := aSplitOf(t, 3, 2)
	cfg, _ := svc.LoadConfig()
	cfg.Split = split
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	r, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.Manifest.BootstrapB64 == "" || r.VerifiedBy != VerifiedByContentKeyAtCreation {
		t.Fatalf("split %v, verified by %q", r.Manifest.BootstrapB64 != "", r.VerifiedBy)
	}

	// With one share that does not reach the key, the run fails.
	beforeTheCheckAtCreation = func(_ []byte, held *atCreation) {
		for id := range held.shares {
			held.shares[id] = bytes.Repeat([]byte{1}, 32)
			return
		}
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })
	if _, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer"); err == nil {
		t.Fatal("a split archive whose shares do not reach the key passed")
	}
}

// A share that does not reassemble the content key fails the check.
func TestAShareThatDoesNotReachTheKeyFailsTheCheck(t *testing.T) {
	split, _ := aSplitOf(t, 3, 2)
	bek, _ := NewBEK()
	firstFactor, _ := NewBEK()
	sealed, wraps, shares, err := splitTheWayIn(bek, firstFactor, split)
	if err != nil {
		t.Fatal(err)
	}
	env := WhatTheWordsOpen{IdentityAID: "Eidentity", Split: split, SealedShares: sealed, SubsetWraps: wraps}
	plain, _ := json.Marshal(env)
	boot := DeriveBootstrapKEKFrom(firstFactor)
	ct, nonce, err := EncryptPayload(boot, PadEnvelope(plain))
	if err != nil {
		t.Fatal(err)
	}
	arch := &ArchiveFile{Manifest: Manifest{BootstrapB64: EncodeB64(ct), BootstrapNonceB64: EncodeB64(nonce)}}
	held := atCreation{bek: bek, firstFactor: firstFactor, shares: shares}
	if err := theSharesGiveBackTheKey(arch, held); err != nil {
		t.Fatalf("honest shares failed: %v", err)
	}
	for id := range shares {
		shares[id] = bytes.Repeat([]byte{1}, 32)
		break
	}
	if err := theSharesGiveBackTheKey(arch, held); err == nil {
		t.Fatal("a share that does not reach the key passed")
	}
}

// An archive whose writer's mark does not check fails the run, as a restore
// would refuse it. One with no mark is kept and not counted as verified.
func TestTheWritersMarkIsCheckedAtCreation(t *testing.T) {
	svc, dest := anOwnedService(t)
	beforeTheCheckAtCreation = func(raw []byte, _ *atCreation) {
		i := bytes.Index(raw, []byte(`"auth_tag_b64":"`))
		if i < 0 {
			t.Fatal("no mark to spoil")
		}
		j := i + len(`"auth_tag_b64":"`)
		if raw[j] == 'A' {
			raw[j] = 'B'
		} else {
			raw[j] = 'A'
		}
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })
	if _, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer"); err == nil {
		t.Fatal("an archive with a spoiled mark passed")
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatal("an archive with a spoiled mark reached the destination")
	}
	beforeTheCheckAtCreation = nil

	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	aFoundedIdentity(t, st)
	defer st.Close()
	ownerSeed, _ := MnemonicToBIP39Seed(testMnemonic, "")
	owner, _ := DeriveSealPublicKey(ownerSeed)
	c := &Collector{Store: st}
	r, err := c.CreateArchive(DefaultCollectOptions([]string{TierCritical}),
		ExportRequest{SnapshotType: SnapshotFull, SealToPublicKeys: [][]byte{owner}})
	if err != nil {
		t.Fatalf("an unattributed archive was refused outright: %v", err)
	}
	arch, err := DecodeArchive(r.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != "" || r.VerifiedAtCreation {
		t.Fatalf("an archive with no mark counted as verified (written by %q)", arch.Manifest.WrittenBy)
	}
}

// A mark made from recovery words that the words this machine holds do not
// reproduce fails the check at creation, in the check's own words: there is
// nobody at creation to ask for other words, so it does not say "either the
// words are wrong". That holds whether or not the held words open the archive.
func TestAMarkTheHeldWordsDidNotMakeFailsTheCheckAtCreation(t *testing.T) {
	ownerSeed, _ := MnemonicToBIP39Seed(testMnemonic, "")
	owner, err := DeriveSealPublicKey(ownerSeed)
	if err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{7}, 64)
	third := bytes.Repeat([]byte{8}, 64)

	made, err := (&Collector{}).CreateArchive(CollectOptions{Tiers: []string{TierCritical}},
		ExportRequest{SealToPublicKeys: [][]byte{owner}, Bundle: &PayloadBundle{Sections: map[string][]byte{}}})
	if err != nil {
		t.Fatal(err)
	}
	arch, err := DecodeArchive(made.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatal("the archive has a way in other than an owner's sealed slot, so its mark is not checked at creation")
	}
	if err := SignWithSeed(arch, other); err != nil {
		t.Fatal(err)
	}
	marked, err := EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}

	for what, held := range map[string][]byte{
		"words that open the archive": ownerSeed,
		"words that open nothing":     third,
	} {
		err := checkAtCreation(&ExportResult{Bytes: marked}, atCreation{seed: held})
		if err == nil {
			t.Fatalf("%s: a mark the held words did not make passed the check at creation", what)
		}
		if !strings.Contains(err.Error(), "does not check against the words this machine made it with") {
			t.Fatalf("%s: the check at creation refused in other words: %v", what, err)
		}
		for _, notForHere := range []string{"either the words are wrong", "these words open this backup"} {
			if strings.Contains(err.Error(), notForHere) {
				t.Fatalf("%s: the check at creation answered as a restore would: %v", what, err)
			}
		}
	}
}

// keyForms is a key as raw bytes and in each text form it could be written in.
func keyForms(key []byte) [][]byte {
	return [][]byte{key,
		[]byte(base64.StdEncoding.EncodeToString(key)),
		[]byte(base64.RawStdEncoding.EncodeToString(key)),
		[]byte(base64.URLEncoding.EncodeToString(key)),
		[]byte(base64.RawURLEncoding.EncodeToString(key)),
		[]byte(hex.EncodeToString(key))}
}

// Nor is the content key in the owner's copy, or in what is pushed to a
// paired machine.
func TestTheContentKeyIsInNeitherTheOwnersCopyNorAPush(t *testing.T) {
	svc, _ := anOwnedService(t)
	if err := svc.Store.SaveIdentity(store.IdentityState{AID: "Eidentity"}); err != nil {
		t.Fatal(err)
	}
	var pushed []byte
	machine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushed, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer machine.Close()
	cfg, _ := svc.LoadConfig()
	cfg.Destinations = []Destination{{ID: "p", Type: DestPairedAgent, Enabled: true, PairedURL: machine.URL}}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var keys [][]byte
	beforeTheCheckAtCreation = func(_ []byte, held *atCreation) {
		keys = append(keys, append([]byte(nil), held.bek...))
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })

	copyOf, err := svc.ExportForTheOwnersDevice()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer"); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || len(pushed) == 0 {
		t.Fatalf("saw %d keys and pushed %d bytes", len(keys), len(pushed))
	}
	for where, b := range map[string][]byte{"the owner's copy": copyOf.Bytes, "the push": pushed} {
		for _, k := range keys {
			for _, f := range keyForms(k) {
				if bytes.Contains(b, f) {
					t.Fatalf("a content key is in %s", where)
				}
			}
		}
	}
}

// An archive marked from the recovery words is checked with them, as a
// restore would check it. On an owned machine with shares set up, an export
// given the phrase is owner-only and carries such a mark.
func TestAnArchiveMarkedFromTheWordsIsCheckedWithThem(t *testing.T) {
	svc, _ := anOwnedService(t)
	split, _ := aSplitOf(t, 3, 2)
	cfg, _ := svc.LoadConfig()
	cfg.Split = split
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	r, err := svc.ExportWithSeed(testMnemonic, "", "", filepath.Join(svc.DataDir, "exports", "x.iab"), []string{TierCritical})
	if err != nil {
		t.Fatalf("an export given the phrase failed: %v", err)
	}
	arch, err := DecodeArchive(r.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.WrittenBy != WrittenBySeed || !OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatalf("not the case under test: written by %q, slots %+v", arch.Manifest.WrittenBy, arch.Manifest.KeySlots)
	}
	// It passed the check at creation. This device was also given the words,
	// so it reopens the archive with them, and says so.
	if !r.VerifiedAtCreation || r.VerifiedBy != VerifiedByThisDeviceKey {
		t.Fatalf("checked at creation %v, verified by %q", r.VerifiedAtCreation, r.VerifiedBy)
	}
}
