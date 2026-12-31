package backup

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// theSettingStoredIs writes parts as default_tiers into the stored
// configuration itself, as an earlier version may have left it.
func theSettingStoredIs(t *testing.T, svc *Service, parts string) {
	t.Helper()
	cfg, err := svc.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["default_tiers"] = json.RawMessage(parts)
	if parts == "" {
		delete(fields, "default_tiers")
	}
	if raw, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(svc.ConfigStore.configPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

const aFileOnlyTheLastPartCarries = "a_file_only_the_last_part_carries.json"

func aFileOnlyTheLastPartCarriesIsHere(t *testing.T, svc *Service) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(svc.DataDir, aFileOnlyTheLastPartCarries), []byte(`{"kept":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func holdsEveryPart(t *testing.T, what string, m Manifest) {
	t.Helper()
	var names []string
	for _, s := range m.Sections {
		names = append(names, s.Name)
	}
	for _, want := range []string{"identity_state", "contacts", "settings", "file:" + aFileOnlyTheLastPartCarries} {
		if !slices.Contains(names, want) {
			t.Errorf("%s does not hold %s", what, want)
		}
	}
	if !slices.Equal(m.Tiers, []string{TierCritical, TierImportant, TierFull}) {
		t.Errorf("%s says it holds %v", what, m.Tiers)
	}
}

// Whatever parts the stored setting names, or whoever asks for a copy names,
// the copy on the device and the archive for a destination hold every part.
func TestACopyHoldsEveryPartWhateverIsStoredOrAskedFor(t *testing.T) {
	for _, stored := range []string{`["tier1"]`, `["tier1","tier2"]`, `["tier2"]`, `["unknown"]`, `[]`, `null`, ``} {
		t.Run("stored "+stored, func(t *testing.T) {
			svc, _ := aPersonsDeviceWithAnIdentity(t)
			aFileOnlyTheLastPartCarriesIsHere(t, svc)
			theSettingStoredIs(t, svc, stored)
			for i, asked := range [][]string{nil, {TierCritical}, {TierCritical, TierImportant}} {
				r, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", fmt.Sprintf("kept-%d.iab", i), asked)
				if err != nil {
					t.Fatal(err)
				}
				holdsEveryPart(t, fmt.Sprintf("the copy asked for with %v", asked), r.Manifest)
			}
			// As the schedule runs one: with the setting it reads.
			cfg, err := svc.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			r, err := svc.exportWithReason(testMnemonic, "", "", "", cfg.DefaultTiers, ReasonDailyTimer)
			if err != nil {
				t.Fatal(err)
			}
			holdsEveryPart(t, "the archive for the destinations", r.Manifest)
		})
	}
}

// A copy for an owner's device holds every part too.
func TestAnOwnersCopyHoldsEveryPartWhateverIsStored(t *testing.T) {
	m, _ := anOwnedService(t)
	aFileOnlyTheLastPartCarriesIsHere(t, m)
	theSettingStoredIs(t, m, `["tier1"]`)
	c, err := m.ExportForTheOwnersDevice(APersonAsked)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	holdsEveryPart(t, "the owner's copy", c.Manifest)
}

// What is stored is read, and written again, as every part.
func TestTheSettingIsReadAndWrittenAsEveryPart(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	every := []string{TierCritical, TierImportant, TierFull}
	theSettingStoredIs(t, svc, `["tier1"]`)
	cfg, err := svc.LoadConfig()
	if err != nil || !slices.Equal(cfg.DefaultTiers, every) {
		t.Fatalf("read as %v (%v)", cfg.DefaultTiers, err)
	}
	cfg.DefaultTiers = []string{TierCritical}
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(svc.ConfigStore.configPath())
	if err != nil {
		t.Fatal(err)
	}
	var stored Config
	if err := json.Unmarshal(raw, &stored); err != nil || !slices.Equal(stored.DefaultTiers, every) {
		t.Fatalf("written as %v (%v)", stored.DefaultTiers, err)
	}
}

// theMarkerBeforeEveryPart is the marker a copy was recorded under before
// every copy held every part.
func theMarkerBeforeEveryPart(t *testing.T, svc *Service) string {
	t.Helper()
	held, _, err := svc.Store.WhatOnlyABackupBringsBack()
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := svc.LoadConfig()
	sealedTo, _ := json.Marshal([][]string{cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64})
	key, err := markersKey(filepath.Join(svc.DataDir, "exports"))
	if err != nil {
		t.Fatal(err)
	}
	files, _, err := svc.filesOnlyABackupBringsBack()
	if err != nil {
		t.Fatal(err)
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte("what a copy must hold, 2\n"))
	h.Write(held)
	h.Write(sealedTo)
	h.Write(files)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// A copy on the device from before every copy held every part is behind, and
// is replaced once without anybody asking.
func TestACopyFromBeforeEveryPartWasHeldIsReplacedOnce(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(svc.DataDir, "exports")
	if err := RememberWhatAnExportHolds(dir, "kept-1.iab", theMarkerBeforeEveryPart(t, svc)); err != nil {
		t.Fatal(err)
	}
	if s := theCopyStands(t, svc); !s.IsBehind || !s.IsOwed {
		t.Fatalf("a copy that may leave parts out is not read as behind: %+v", s)
	}
	theWords := func() (string, error) {
		seed, err := MnemonicToBIP39Seed(testMnemonic, "")
		return EncodeB64(seed), err
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-1.iab", theWords); err != nil || !wrote {
		t.Fatalf("it was not replaced: %v %v", wrote, err)
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-2.iab", noSeedIsAsked(t)); err != nil || wrote {
		t.Fatalf("it was replaced twice: %v %v", wrote, err)
	}
}

// A destination whose complete archive is from before every archive held
// every part is sent a complete one at the next run, once: also where that
// run fails, and whatever the runs after it are.
func TestADestinationsArchiveFromBeforeEveryPartWasHeldIsReplacedOnce(t *testing.T) {
	store := &aStoreWhoseLineMayFail{held: map[string][]byte{}}
	svc, run := aPersonsDeviceThatSendsTo(t, store)
	if r, _ := run(); r.SnapshotType != SnapshotFull {
		t.Fatalf("the first run was %s", r.SnapshotType)
	}
	// The state as an earlier version wrote it, which kept nothing of this.
	raw, err := os.ReadFile(svc.ConfigStore.deltaStatePath())
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	delete(fields, "holds_every_tier")
	raw, _ = json.Marshal(fields)
	var earlier DeltaState
	if err := json.Unmarshal(raw, &earlier); err != nil {
		t.Fatal(err)
	}
	earlier.LastFullAt = time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	earlier.ChainDigestQB64, _ = ComputeDeltaStateDigest(earlier)
	if err := svc.ConfigStore.SaveDeltaState(earlier); err != nil {
		t.Fatal(err)
	}

	store.fails = true
	if r, d := run(); r.SnapshotType != SnapshotFull || d.LastError == "" {
		t.Fatalf("the next run was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
	store.fails = false
	r, d := run()
	if r.SnapshotType != SnapshotFull || d.LastError != "" {
		t.Fatalf("the run after a failed one was %s with %q against the destination", r.SnapshotType, d.LastError)
	}
	if err := theNewestThereOpens(t, svc); err != nil {
		t.Fatal(err)
	}
	if r, _ := run(); r.SnapshotType != SnapshotDelta {
		t.Fatalf("every run is a complete archive now: %s", r.SnapshotType)
	}
}
