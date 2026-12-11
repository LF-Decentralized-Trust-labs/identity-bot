package backup

import (
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/store"
)

func aPersonsDeviceWithAnIdentity(t *testing.T) (*Service, *store.SQLiteStore) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	aFoundedIdentity(t, st)
	return aServiceOnAPersonsDevice(dir, st), st
}

// anOwnerIdentityIsMinted keeps an owner identity made from a new draw, as a
// device that is about to found or claim an organisation does.
func anOwnerIdentityIsMinted(t *testing.T, st *store.SQLiteStore, aid string) {
	t.Helper()
	drawn := make([]byte, store.DrawnSize)
	if _, err := rand.Read(drawn); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordDraw(8, drawn); err != nil {
		t.Fatal(err)
	}
	if err := st.RememberDrawnMachineOwnerIdentity(aid, drawn, "organisation"); err != nil {
		t.Fatal(err)
	}
}

func theCopyStands(t *testing.T, svc *Service) TheCopyOnThisDevice {
	t.Helper()
	stands, err := svc.HowTheCopyOnThisDeviceStands()
	if err != nil {
		t.Fatal(err)
	}
	return stands
}

func noSeedIsAsked(t *testing.T) func() (string, error) {
	return func() (string, error) {
		t.Helper()
		return "", errors.New("the seed was asked for though the words were given")
	}
}

// A copy made before the device became an owner is behind, and status says
// so; the copy made after it is not.
func TestACopyMadeBeforeAnOwnerIdentityIsBehind(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)

	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	if s := theCopyStands(t, svc); s.IsBehind || s.IsOwed {
		t.Fatalf("a copy just made is read as behind: %+v", s)
	}
	before := theCopyStands(t, svc).MustHold

	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityMintedAfterTheCopy000000000000")

	s := theCopyStands(t, svc)
	if !s.IsBehind || !s.IsOwed {
		t.Fatalf("the copy from before the owner identity is not read as behind: %+v", s)
	}
	if s.MustHold == before {
		t.Fatal("what a copy must hold is named the same before and after an owner identity was minted")
	}
	status, err := svc.Status()
	if err != nil {
		t.Fatal(err)
	}
	if !status.CopyOnDeviceIsBehind || status.MustHold != s.MustHold {
		t.Fatalf("status does not say the copy is behind: behind=%v must_hold=%q", status.CopyOnDeviceIsBehind, status.MustHold)
	}

	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-2.iab", nil); err != nil {
		t.Fatal(err)
	}
	if s := theCopyStands(t, svc); s.IsBehind || s.IsOwed {
		t.Fatalf("the copy made after the owner identity is read as behind: %+v", s)
	}
}

// Each change of what only a backup brings back leaves the copy behind.
func TestEachChangeOfWhatOnlyABackupBringsBackLeavesTheCopyBehind(t *testing.T) {
	const owner = "EOwnerIdentityWhoseRecordChanges000000000000"
	changes := []struct {
		name string
		make func(t *testing.T, svc *Service, st *store.SQLiteStore)
	}{
		{"an owner identity is minted", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			anOwnerIdentityIsMinted(t, st, "EAnotherOwnerIdentity00000000000000000000000")
		}},
		{"an owner identity is given up", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if err := st.GiveUpMachineOwnerIdentity(owner, "EAnIdentityAgentItIsGivenUpFor00000000000000"); err != nil {
				t.Fatal(err)
			}
		}},
		{"an owner identity's log is known to hold two events at one place", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if err := st.MarkMachineOwnerIdentityDuplicitous(owner, 1); err != nil {
				t.Fatal(err)
			}
		}},
		{"a contact is given its own identifier", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			drawn := make([]byte, store.DrawnSize)
			if _, err := rand.Read(drawn); err != nil {
				t.Fatal(err)
			}
			if err := st.RecordDraw(1, drawn); err != nil {
				t.Fatal(err)
			}
			if err := st.GiveContactItsKey(store.ContactRecord{AID: "EAContact00000000000000000000000000000000000",
				RelationshipAID: "EOurIdentifierWithThatContact0000000000000000", KeyScheme: 1, KeyBytes: drawn}); err != nil {
				t.Fatal(err)
			}
		}},
		{"a place of an owner identity's log is reserved", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if _, err := st.DB().Exec(`INSERT INTO owner_log_reservations (owner_aid, seq_num, prior_digest, digest, event_bytes_b64)
				VALUES (?, 1, 'EThePriorEvent000000000000000000000000000000', 'ETheEventReserved000000000000000000000000000', 'e30=')`, owner); err != nil {
				t.Fatal(err)
			}
		}},
		{"an owner identity signs a rotation of an organisation", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if _, err := st.KeepTheRotationSignedAt(store.AnOwnersRotationSignature{
				OrganisationAID: "EAnOrganisation00000000000000000000000000000", EstSN: 0,
				EstDigest: "EItsNewestEstablishmentEvent0000000000000000", SN: 1,
				PriorDigest: "EItsNewestEstablishmentEvent0000000000000000",
				Digest:      "ETheRotationSigned00000000000000000000000000", OwnerAID: owner}); err != nil {
				t.Fatal(err)
			}
		}},
		{"the identity's keys are handed to its owners", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if _, err := st.DB().Exec(`UPDATE identity SET handed_over = 1`); err != nil {
				t.Fatal(err)
			}
		}},
		{"an Identity Agent is checked to be anchored by an owner identity", func(t *testing.T, _ *Service, st *store.SQLiteStore) {
			if _, err := st.DB().Exec(`INSERT INTO adopted_agents (aid, signs_as_aid, url, owner_aid, standing)
				VALUES ('EAnIdentityAgentItOwns0000000000000000000000', 'EAnIdentityAgentItOwns0000000000000000000000', 'https://example.test', ?, 'owner')`, owner); err != nil {
				t.Fatal(err)
			}
		}},
		{"it agrees to hold a share of another identity's recovery", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			dir := filepath.Join(svc.DataDir, "shares_held")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "a-holding.json"), []byte(`{"private_key_b64":"AAAA"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"an asset is made", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			if err := os.WriteFile(filepath.Join(svc.DataDir, "assets.json"), []byte(`[{"id":"an asset"}]`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"an identifier is given messaging keys", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			if err := os.WriteFile(filepath.Join(svc.DataDir, "didcomm_keys.json"), []byte(`{"EAnIdentifier":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"somebody is let in to an asset", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			if err := os.WriteFile(filepath.Join(svc.DataDir, "asset_members.json"), []byte(`[{"asset":"an asset","member":"EAMember"}]`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"an employee is recorded", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			if err := os.WriteFile(filepath.Join(svc.DataDir, "employees.json"), []byte(`[{"aid":"EAnEmployee"}]`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"a sign-in relationship is forgotten", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			if err := os.WriteFile(filepath.Join(svc.DataDir, "login_forgotten_parties.json"), []byte(`{"a party":1}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"an owner is added to those its archives are sealed to", func(t *testing.T, svc *Service, _ *store.SQLiteStore) {
			cfg, err := svc.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			cfg.SealToPublicKeysB64 = append(cfg.SealToPublicKeysB64, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
			if err := svc.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range changes {
		t.Run(c.name, func(t *testing.T) {
			svc, st := aPersonsDeviceWithAnIdentity(t)
			anOwnerIdentityIsMinted(t, st, owner)
			if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
				t.Fatal(err)
			}
			if s := theCopyStands(t, svc); s.IsBehind {
				t.Fatalf("a copy just made is read as behind: %+v", s)
			}
			c.make(t, svc, st)
			if s := theCopyStands(t, svc); !s.IsBehind {
				t.Fatalf("the copy from before is not read as behind: %+v", s)
			}
		})
	}
}

// What a copy must hold is named the same for as long as none of it changes,
// whatever else the device does.
func TestWhatACopyMustHoldIsNamedTheSameUntilItChanges(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityThatStaysAsItIs000000000000000")
	first, _, err := svc.WhatACopyMustHold()
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveSettings(store.SettingsData{TunnelProvider: "changed"}); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	second, _, err := svc.WhatACopyMustHold()
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("what a copy must hold was named differently though none of it changed")
	}
}

// A copy written before copies were recorded with what they hold was written
// before copies were signed by their identity, so no restore takes it: it is
// behind whatever the device holds (rule 6), and stays so when the device
// comes to hold something only a backup brings back.
func TestACopyWithNothingRecordedIsBehind(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	dir := filepath.Join(svc.DataDir, "exports")
	if _, err := svc.ExportWithSeed(testMnemonic, "", "", filepath.Join(dir, "kept-1.iab"), nil); err != nil {
		t.Fatal(err)
	}
	if err := KeepTheNewestExports(dir, "kept-1.iab"); err != nil {
		t.Fatal(err)
	}
	if _, anything, err := svc.WhatACopyMustHold(); err != nil || anything {
		t.Fatalf("not the case under test: the device holds something only a backup brings back (%v)", err)
	}
	if s := theCopyStands(t, svc); !s.IsBehind || !s.IsOwed {
		t.Fatalf("a copy with nothing recorded is not read as behind on a device that holds nothing only a backup brings back: %+v", s)
	}
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityMintedAfterTheCopy000000000000")
	if s := theCopyStands(t, svc); !s.IsBehind || !s.IsOwed {
		t.Fatalf("a copy with nothing recorded is not read as behind: %+v", s)
	}
}

// A copy that is behind is written again once, and not again until what it
// must hold changes; with no copy at all one is written only when there is
// something only a backup brings back.
func TestACopyThatIsBehindIsWrittenAgainOnce(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	theWords := func() (string, error) {
		seed, err := MnemonicToBIP39Seed(testMnemonic, "")
		return EncodeB64(seed), err
	}

	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-0.iab", theWords); err != nil || wrote {
		t.Fatalf("a copy was written for a device that holds nothing only a backup brings back: %v %v", wrote, err)
	}
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityMintedWithNoCopy00000000000000")
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-1.iab", theWords); err != nil || !wrote {
		t.Fatalf("no copy was written though the device holds an owner identity and has none: %v %v", wrote, err)
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-2.iab", noSeedIsAsked(t)); err != nil || wrote {
		t.Fatalf("a second copy was written though nothing changed: %v %v", wrote, err)
	}
	if _, err := os.Stat(filepath.Join(svc.DataDir, "exports", "changed-2.iab")); err == nil {
		t.Fatal("a second copy is on the device")
	}
	if err := st.GiveUpMachineOwnerIdentity("EOwnerIdentityMintedWithNoCopy00000000000000", "EAnIdentityAgent0000000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-3.iab", theWords); err != nil || !wrote {
		t.Fatalf("no copy was written after the owner identity was given up: %v %v", wrote, err)
	}
	if got := newestExportName(filepath.Join(svc.DataDir, "exports")); got != "changed-3.iab" {
		t.Fatalf("the newest copy on the device is %q", got)
	}
}

// An Identity Agent that writes no backup, because nothing but the device it
// runs on could open one, is never owed a copy.
func TestNoCopyIsOwedWhereNoBackupIsWritten(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	svc.TheSeedIsATwentyFourWordPhrases = func() bool { return false }
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityOnADeviceThatWritesNoBackup000")
	if s := theCopyStands(t, svc); s.IsOwed {
		t.Fatalf("a copy is owed where none is written: %+v", s)
	}
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-1.iab", noSeedIsAsked(t)); err != nil || wrote {
		t.Fatalf("a copy was written where none is: %v %v", wrote, err)
	}
}

// What each copy holds is a record of this device's own folder, and is not
// carried in a backup.
func TestWhatEachCopyHoldsIsNotCarried(t *testing.T) {
	if skipReason(filepath.Join("exports", whatEachExportHolds)) == "" {
		t.Fatal("the record of what each copy on this device holds would be carried in a backup")
	}
	for _, name := range []string{theMarkersKey, theMarkersKey + ".tmp"} {
		if skipReason(filepath.Join("exports", name)) == "" {
			t.Fatalf("%s, the key this device's markers are made with, would be carried in a backup", name)
		}
	}
}

// A marker says something to the device that made it and to nobody else.
// Two devices that hold exactly the same give different markers, so a marker
// cannot be matched against a guess of what it was taken over, or against
// another device's. A device that loses its key draws another, and reads
// every copy it has as behind.
func TestAMarkerTellsNothingOffTheDevice(t *testing.T) {
	// Two devices on copies of one database: what each holds is the same to
	// the byte.
	one, st := aPersonsDeviceWithAnIdentity(t)
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityHeldByBothDevices0000000000000")
	held, _, err := st.WhatOnlyABackupBringsBack()
	if err != nil {
		t.Fatal(err)
	}
	other := aServiceOnAPersonsDevice(t.TempDir(), st)
	heldByOther, _, err := other.Store.WhatOnlyABackupBringsBack()
	if err != nil || string(held) != string(heldByOther) {
		t.Fatalf("the two devices do not hold the same: %v", err)
	}

	first, _, err := one.WhatACopyMustHold()
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := other.WhatACopyMustHold()
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two devices that hold the same give the same marker, so a marker says something off its device")
	}
	if again, _, _ := one.WhatACopyMustHold(); again != first {
		t.Fatal("one device gave two markers for the same")
	}

	// The key is 32 bytes beside the copies, readable by this user alone.
	keyPath := filepath.Join(one.DataDir, "exports", theMarkersKey)
	info, err := os.Stat(keyPath)
	if err != nil || info.Size() != 32 {
		t.Fatalf("the key markers are made with: %v", err)
	}

	// A copy is made, then the key is lost: the copy is read as behind, never
	// as current under a marker nobody can make again.
	theWords := func() (string, error) {
		seed, err := MnemonicToBIP39Seed(testMnemonic, "")
		return EncodeB64(seed), err
	}
	if wrote, err := one.WriteACopyIfTheOneHereIsBehind("changed-1.iab", theWords); err != nil || !wrote {
		t.Fatalf("no copy was written: %v %v", wrote, err)
	}
	if theCopyStands(t, one).IsBehind {
		t.Fatal("the copy just written is behind")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	after := theCopyStands(t, one)
	if after.MustHold == first || !after.IsBehind || !after.IsOwed {
		t.Fatalf("after its key was lost the device says %+v", after)
	}
}

// A copy that could not be written changes nothing about how the copy
// stands: it is still behind, and still owed.
func TestACopyThatCouldNotBeWrittenIsStillOwed(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityWhoseCopyFails0000000000000000")
	noSeed := func() (string, error) { return "", errors.New("the root seed could not be read") }
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed-1.iab", noSeed); err == nil || wrote {
		t.Fatalf("a copy was written with no seed: %v %v", wrote, err)
	}
	if stands := theCopyStands(t, svc); !stands.IsOwed {
		t.Fatalf("after a copy that could not be written, none is owed: %+v", stands)
	}
	if _, err := os.Stat(filepath.Join(svc.DataDir, "exports", "changed-1.iab")); err == nil {
		t.Fatal("a copy that could not be written is on the device")
	}
}

// An archive is at its name whole or not at all. One left half written by a
// device that stopped is not read as a copy, is not carried in a backup, and
// is cleared by the next copy; and a name written again says nothing of what
// it holds until the new archive is there.
func TestAnArchiveCutShortIsNotACopy(t *testing.T) {
	svc, st := aPersonsDeviceWithAnIdentity(t)
	anOwnerIdentityIsMinted(t, st, "EOwnerIdentityWhoseRecordChanges000000000000")
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(svc.DataDir, "exports")
	whole, err := os.ReadFile(filepath.Join(dir, "kept-1.iab"))
	if err != nil {
		t.Fatal(err)
	}

	// The device stopped part way through writing a later copy.
	cut := filepath.Join(dir, "kept-2.iab"+archiveBeingWritten)
	if err := os.WriteFile(cut, whole[:len(whole)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if why := skipReason("exports/kept-2.iab" + archiveBeingWritten); why == "" {
		t.Fatal("an archive still being written is carried in a backup")
	}
	if s := theCopyStands(t, svc); s.IsBehind {
		t.Fatalf("half an archive is read as the newest copy: %+v", s)
	}
	if _, err := os.Stat(filepath.Join(dir, "kept-2.iab")); !os.IsNotExist(err) {
		t.Fatalf("there is a file at the name the cut copy was for: %v", err)
	}

	// A name written again: what it held is forgotten before the write.
	if holds := readWhatEachExportHolds(dir); holds["kept-1.iab"] == "" {
		t.Fatal("nothing was recorded for the copy")
	}
	ForgetWhatAnExportHolds(dir, "kept-1.iab")
	if holds := readWhatEachExportHolds(dir); holds["kept-1.iab"] != "" {
		t.Fatal("what a name held is still recorded when it is to be written again")
	}
	if s := theCopyStands(t, svc); !s.IsBehind {
		t.Fatalf("a copy with nothing recorded, on a device that holds an owner identity, is not behind: %+v", s)
	}

	// The next copy clears what was cut short, and is whole.
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cut); !os.IsNotExist(err) {
		t.Fatalf("the archive cut short is still there: %v", err)
	}
	if s := theCopyStands(t, svc); s.IsBehind {
		t.Fatalf("the copy just written is read as behind: %+v", s)
	}
}
