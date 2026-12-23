package backup

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"identity-agent-core/devicekind"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/store"
)

// An owned machine cannot reopen what it sends, so each archive is checked at
// creation with its content key, on the finished bytes, before that key is
// wiped. That check is recorded, and it is not called verified (ADR-029
// Amendment 10, decision 6): the machine cannot open its own backups, so it never says it did.
// Status says "written, not yet opened by an owner" until an owner's device
// has opened one, and "verified by an owner" with the date from then.
func TestAnOwnedMachinesArchiveIsCheckedAtCreationAndVerifiedOnlyByAnOwner(t *testing.T) {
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
	if !r.VerifiedAtCreation || r.VerifiedBy != "" || r.VerifiedAt != "" {
		t.Fatalf("checked at creation %v, and called verified by %q at %q", r.VerifiedAtCreation, r.VerifiedBy, r.VerifiedAt)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.OwnersCheck == nil || st.OwnersCheck.State != WrittenNotYetOpenedByAnOwner || st.OwnersCheck.At != "" {
		t.Fatalf("status does not say written, not yet opened by an owner: %+v", st.OwnersCheck)
	}
	if st.VerifiedBy != "" || st.LastVerifiedAt != "" || st.Health == "green" || st.NotBackedUp != nil {
		t.Fatalf("status before an owner has opened one: verified by %q at %q, health %s, not backed up %+v",
			st.VerifiedBy, st.LastVerifiedAt, st.Health, st.NotBackedUp)
	}
	if len(st.History) == 0 || st.History[0].Verified || st.History[0].VerifiedBy != "" || !st.History[0].CheckedAtCreation {
		t.Fatalf("the run is recorded as %+v", st.History)
	}
	// A run an earlier build recorded as verified at creation is shown as
	// what it was: checked, and not verified.
	hist, _ := svc.ConfigStore.LoadHistory()
	hist[0].Verified, hist[0].VerifiedBy = true, VerifiedByContentKeyAtCreation
	raw, _ := json.Marshal(hist)
	if err := os.WriteFile(svc.ConfigStore.historyPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := svc.Status(); st.LastVerifiedAt != "" || st.VerifiedBy != "" || st.History[0].Verified {
		t.Fatalf("an earlier build's record is still shown as verified: %q %q %+v", st.LastVerifiedAt, st.VerifiedBy, st.History[0])
	}
	// An owner's device opens one.
	opened := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := svc.RecordOpenedByAnOwner(opened); err != nil {
		t.Fatal(err)
	}
	st, err = svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.OwnersCheck == nil || st.OwnersCheck.State != VerifiedByAnOwner || st.OwnersCheck.At != opened.Format(time.RFC3339) ||
		st.VerifiedBy != VerifiedByAnOwnersDevice || st.LastVerifiedAt != opened.Format(time.RFC3339) || st.Health != "green" {
		t.Fatalf("status after an owner opened one: %+v, verified by %q at %q, health %s (%s / %s)",
			st.OwnersCheck, st.VerifiedBy, st.LastVerifiedAt, st.Health, st.Protection, st.LocalDisaster)
	}
	theArchive := theArchiveSentTo(t, dest, r)
	if _, _, err := OpenArchive(theArchive, OpenRequest{Mnemonic: testMnemonic}); err != nil {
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
		"the archive": theArchive, "what was sent": sentBytes, "the delta state": deltaState,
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
		// It is never held whole, so what it must open to is the digest of
		// what was sealed.
		"what was sealed": func(_ []byte, held *atCreation) {
			held.plain = DigestSectionMust([]byte("not what was sealed"))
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
	r, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if !r.VerifiedAtCreation {
		t.Fatal("the owner's copy was not checked at creation")
	}
}

// A person's device whose stored seed makes its identity's key reopens its
// archive with that seed, and says it is verified (ADR-029 Amendment 10,
// decision 6). Where its seed
// does not make the key, or it is not a person's device at all, and it has
// no owner to seal to, it writes no archive and says why (decision 7).
func TestOnlyAPersonsDeviceWhoseSeedMakesItsKeyVerifiesWithItsOwnKey(t *testing.T) {
	svc, dest := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	cfg.SealToPublicKeysB64 = nil
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	notWritten := func(what string) {
		t.Helper()
		r, err := svc.exportWithReason(testMnemonic, "", "", "", []string{TierCritical}, "daily_timer")
		if !errors.Is(err, ErrNothingElseCouldOpenIt) || r != nil {
			t.Fatalf("%s: want no archive and %q, got %v", what, CodeNothingElseCouldOpenIt, err)
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 0 {
			t.Fatalf("%s: an archive reached the destination", what)
		}
		st, err := svc.Status()
		if err != nil {
			t.Fatal(err)
		}
		if st.NotBackedUp == nil || st.NotBackedUp.Code != CodeNothingElseCouldOpenIt || st.NotBackedUp.Reason != WhyNothingElseCouldOpenIt ||
			st.LastVerifiedAt != "" || st.VerifiedBy != "" || st.OwnersCheck != nil {
			t.Fatalf("%s: status says %+v, verified by %q at %q", what, st.NotBackedUp, st.VerifiedBy, st.LastVerifiedAt)
		}
	}
	svc.Kind, svc.TheSeedMakesTheIdentitysKey = devicekind.Machine, func() bool { return true }
	notWritten("a machine with no owner")
	svc.Kind = devicekind.FrontEndOnly
	notWritten("a front end only")
	svc.Kind = devicekind.Undeclared
	notWritten("no declared kind")
	svc.Kind, svc.TheSeedMakesTheIdentitysKey = devicekind.PersonsDevice, func() bool { return false }
	notWritten("a person's device whose seed does not make its identity's key")
	svc.TheSeedMakesTheIdentitysKey = nil
	notWritten("a person's device that cannot say whether its seed makes the key")

	// A person's device whose seed makes its key, and whose seed an earlier
	// version was handed, is not backed up either, and says why.
	svc.TheSeedMakesTheIdentitysKey = func() bool { return true }
	for what, isTwentyFour := range map[string]func() bool{
		"whose seed is not known to be a 24-word phrase's": func() bool { return false },
		"that cannot say what its seed's phrase was":       nil,
	} {
		svc.TheSeedIsATwentyFourWordPhrases = isTwentyFour
		if _, err := svc.exportWithReason(testMnemonic, "", "", "", []string{TierCritical}, "daily_timer"); !errors.Is(err, ErrNothingElseCouldOpenIt) {
			t.Fatalf("a person's device %s wrote a backup: %v", what, err)
		}
		st, err := svc.Status()
		if err != nil {
			t.Fatal(err)
		}
		if st.NotBackedUp == nil || st.NotBackedUp.Code != CodeWordsFromAnEarlierVersion || st.LastVerifiedAt != "" ||
			svc.WhyNoBackupIsWritten().Code != CodeWordsFromAnEarlierVersion {
			t.Fatalf("a person's device %s: status says %+v, verified at %q", what, st.NotBackedUp, st.LastVerifiedAt)
		}
	}

	svc.TheSeedIsATwentyFourWordPhrases = func() bool { return true }
	r, err := svc.exportWithReason(testMnemonic, "", "", "", []string{TierCritical}, "daily_timer")
	if err != nil {
		t.Fatal(err)
	}
	if r.VerifiedBy != VerifiedByThisDeviceKey || r.VerifiedAtCreation {
		t.Fatalf("verified by %q (at creation %v)", r.VerifiedBy, r.VerifiedAtCreation)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.NotBackedUp != nil || st.VerifiedBy != VerifiedByThisDeviceKey || st.LastVerifiedAt == "" || st.OwnersCheck != nil {
		t.Fatalf("a person's device's status: %+v, verified by %q at %q", st.NotBackedUp, st.VerifiedBy, st.LastVerifiedAt)
	}
	// The same history, read on a device that may not say verified, is not.
	svc.Kind = devicekind.Machine
	if st, _ := svc.Status(); st.LastVerifiedAt != "" || st.VerifiedBy != "" {
		t.Fatalf("a run this device reopened is shown as verified on a machine: %q %q", st.VerifiedBy, st.LastVerifiedAt)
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
	if r.Manifest.BootstrapB64 == "" || !r.VerifiedAtCreation || r.VerifiedBy != "" {
		t.Fatalf("split %v, checked at creation %v, called verified by %q", r.Manifest.BootstrapB64 != "", r.VerifiedAtCreation, r.VerifiedBy)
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

// An archive whose signature by its identity does not check fails the run,
// as a restore would refuse it, and nothing reaches the destination. One made
// with no signer is kept and not counted as verified: no restore takes it.
func TestTheIdentitysSignatureIsCheckedAtCreation(t *testing.T) {
	svc, dest := anOwnedService(t)
	beforeTheCheckAtCreation = func(raw []byte, _ *atCreation) {
		i := bytes.Index(raw, []byte(`"identity_sigs":["`))
		if i < 0 {
			t.Fatal("no signature to spoil")
		}
		// Past the signature's code, into the signature itself.
		j := i + len(`"identity_sigs":["`) + 10
		if raw[j] == 'A' {
			raw[j] = 'B'
		} else {
			raw[j] = 'A'
		}
	}
	t.Cleanup(func() { beforeTheCheckAtCreation = nil })
	_, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer")
	if !errors.Is(err, ErrIdentitySignatureInvalid) {
		t.Fatalf("an archive with a spoiled signature was answered %v", err)
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatal("an archive with a spoiled signature reached the destination")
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
		t.Fatalf("an archive made with no signer was refused outright: %v", err)
	}
	arch, err := DecodeArchive(r.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if CarriesTheIdentitysSignature(arch.Manifest) || r.VerifiedAtCreation {
		t.Fatalf("an archive made with no signer counted as verified (signatures %v)", arch.Manifest.IdentitySigs)
	}
	if _, err := ReadSigned(r.Bytes); !errors.Is(err, ErrArchiveNotSigned) {
		t.Fatalf("an archive made with no signer was read as a signed one: %v", err)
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

	copyOf, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, "daily_timer"); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 2 || len(pushed) == 0 {
		t.Fatalf("saw %d keys and pushed %d bytes", len(keys), len(pushed))
	}
	for where, b := range map[string][]byte{"the owner's copy": theBytesOf(t, copyOf), "the push": pushed} {
		for _, k := range keys {
			for _, f := range keyForms(k) {
				if bytes.Contains(b, f) {
					t.Fatalf("a content key is in %s", where)
				}
			}
		}
	}
}

// An archive made from the recovery words is checked with them, as a
// restore would check it. On an owned machine with shares set up, an export
// given the phrase is owner-only and carries its identity's signature.
func TestAnArchiveMarkedFromTheWordsIsCheckedWithThem(t *testing.T) {
	svc, _ := anOwnedService(t)
	split, _ := aSplitOf(t, 3, 2)
	cfg, _ := svc.LoadConfig()
	cfg.Split = split
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(svc.DataDir, "exports", "x.iab")
	r, err := svc.ExportWithSeed(testMnemonic, "", "", path, []string{TierCritical})
	if err != nil {
		t.Fatalf("an export given the phrase failed: %v", err)
	}
	// Written to this device a section at a time, so read from where it was
	// written.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	arch, err := DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !carriesAllOfTheIdentitysFields(arch.Manifest) || !OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatalf("not the case under test: signatures %v, slots %+v", arch.Manifest.IdentitySigs, arch.Manifest.KeySlots)
	}
	if _, err := checkTheIdentitySigned(raw, nil, svc.ArchiveSigner); err != nil {
		t.Fatalf("its identity's signature does not check: %v", err)
	}
	// It passed the check at creation, and this machine reopened it with the
	// words it was given. A machine with owners still does not call it
	// verified: that is for an owner's device to say.
	if !r.VerifiedAtCreation || r.VerifiedBy != "" {
		t.Fatalf("checked at creation %v, called verified by %q", r.VerifiedAtCreation, r.VerifiedBy)
	}
}
