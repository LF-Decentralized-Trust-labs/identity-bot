package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave/seedwraptest"
)

// aDeviceWithACopyOfItsMessagingKeys is a device whose one copy, a.iab, holds
// its messaging keys.
func aDeviceWithACopyOfItsMessagingKeys(t *testing.T) (svc *Service, dir string) {
	t.Helper()
	seedwraptest.ThisMachineCanProtectASeed(t)
	svc, _ = anOwnedService(t)
	if err := (keysetfiles.Files{DataDir: svc.DataDir}).Put(keysetfiles.Keyset{Name: "EOwn", Keys: json.RawMessage(`{"x_priv":"own"}`)}); err != nil {
		t.Fatal(err)
	}
	aCopyIsWritten(t, svc, "a.iab")
	return svc, filepath.Join(svc.DataDir, "exports")
}

func aCopyIsWritten(t *testing.T, svc *Service, name string) {
	t.Helper()
	if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
		t.Fatal(err)
	}
}

func theListOfCopiesIs(t *testing.T, dir string, names ...string) {
	t.Helper()
	if err := writeTheListOfExports(filepath.Join(dir, exportLedger), names); err != nil {
		t.Fatal(err)
	}
}

// aThinCopyIsThere puts a copy made with the first two tiers only in dir, as an
// earlier version made it.
func aThinCopyIsThere(t *testing.T, svc *Service, dir, name string) {
	t.Helper()
	tiers := []string{TierCritical, TierImportant}
	made, err := (&Collector{DataDir: svc.DataDir, Store: svc.Store}).CreateArchive(
		DefaultCollectOptions(tiers), ExportRequest{Mnemonic: testMnemonic, Tiers: tiers, SnapshotType: SnapshotFull, ArchiveSigner: svc.ArchiveSigner})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), made.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if holdsTheMessagingKeys(filepath.Join(dir, name)) || !readsBackWhole(filepath.Join(dir, name)) {
		t.Fatalf("%s is not a whole copy without the messaging keys", name)
	}
}

func theMessagingKeysOpenNoMore(t *testing.T, svc *Service) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(svc.DataDir, keysetfiles.DeviceKeyFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

func theCopiesThereAre(t *testing.T, dir string, want ...string) {
	t.Helper()
	found, _ := filepath.Glob(filepath.Join(dir, "*.iab"))
	for i := range found {
		found[i] = filepath.Base(found[i])
	}
	if !slices.Equal(found, want) {
		t.Fatalf("the device holds %v; want %v", found, want)
	}
}

// The newest copy from before is thin. The older one that holds the messaging
// keys is the one that is kept once they open no more.
func TestAThinCopyIsNotKeptInThePlaceOfTheOneWithTheMessagingKeys(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aThinCopyIsThere(t, svc, dir, "b.iab")
	theListOfCopiesIs(t, dir, "a.iab", "b.iab")
	theMessagingKeysOpenNoMore(t, svc)
	for _, name := range []string{"c.iab", "d.iab", "e.iab"} {
		aCopyIsWritten(t, svc, name)
	}
	theCopiesThereAre(t, dir, "a.iab", "d.iab", "e.iab")
	if messagingKeysWarning(svc.DataDir) == "" {
		t.Error("nothing says that the backups lack them")
	}
}

// A device from when three were kept is brought to two before a new copy is
// made. Where the newest two are thin, the older one with the messaging keys
// stays, also where the new copy then has no room.
func TestBringingADeviceToTwoKeepsTheCopyWithTheMessagingKeys(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aThinCopyIsThere(t, svc, dir, "b.iab")
	aThinCopyIsThere(t, svc, dir, "c.iab")
	theListOfCopiesIs(t, dir, "a.iab", "b.iab", "c.iab")
	theMessagingKeysOpenNoMore(t, svc)

	free := freeBytes
	thisMuchIsFree(t, 1)
	var noRoom *ErrNoRoomForACopy
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "d.iab", nil); !errors.As(err, &noRoom) {
		t.Fatalf("with no room the copy ended with %v", err)
	}
	theCopiesThereAre(t, dir, "a.iab", "b.iab", "c.iab")
	freeBytes = free

	aCopyIsWritten(t, svc, "d.iab")
	aCopyIsWritten(t, svc, "e.iab")
	theCopiesThereAre(t, dir, "a.iab", "d.iab", "e.iab")
}

// Once a new copy holds the messaging keys, nothing older is kept for them.
func TestANewCopyWithTheMessagingKeysReplacesTheOnesFromBefore(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aThinCopyIsThere(t, svc, dir, "b.iab")
	aThinCopyIsThere(t, svc, dir, "c.iab")
	theListOfCopiesIs(t, dir, "a.iab", "b.iab", "c.iab")
	aCopyIsWritten(t, svc, "d.iab")
	theCopiesThereAre(t, dir, "c.iab", "d.iab")
}

// An earlier version marked the thin copy to be kept. The older one that holds
// the messaging keys, still there, takes its place.
func TestAThinCopyThatWasMarkedGivesItsPlaceToTheOneWithTheMessagingKeys(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	time.Sleep(1100 * time.Millisecond) // a header says when to the second
	aThinCopyIsThere(t, svc, dir, "b.iab")
	theListOfCopiesIs(t, dir, "a.iab", "b.iab")
	theMessagingKeysOpenNoMore(t, svc)
	aCopyIsWritten(t, svc, "c.iab")
	if err := os.WriteFile(filepath.Join(dir, keptForItsKeys), []byte(`"b.iab"`), 0o600); err != nil {
		t.Fatal(err)
	}
	theListOfCopiesIs(t, dir, "b.iab", "a.iab", "c.iab")
	for _, name := range []string{"d.iab", "e.iab"} {
		aCopyIsWritten(t, svc, name)
	}
	theCopiesThereAre(t, dir, "a.iab", "d.iab", "e.iab")
}

// A copy an earlier version made after the keys were sealed carries the note
// that stands in their place. It does not hold them.
func TestACopyThatCarriesTheNoteDoesNotHoldTheMessagingKeys(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	if !holdsTheMessagingKeys(filepath.Join(dir, "a.iab")) {
		t.Fatal("the copy with the messaging keys is not known as one")
	}
	note, err := os.ReadFile(filepath.Join(svc.DataDir, keysetfiles.TogetherFile))
	if err != nil {
		t.Fatal(err)
	}
	collector := &Collector{DataDir: svc.DataDir, Store: svc.Store}
	bundle, _, err := collector.Collect(DefaultCollectOptions([]string{TierCritical}))
	if err != nil {
		t.Fatal(err)
	}
	if err := bundle.addSection(FileSectionPrefix+keysetfiles.TogetherFile, note); err != nil {
		t.Fatal(err)
	}
	made, err := collector.CreateArchive(CollectOptions{},
		ExportRequest{Mnemonic: testMnemonic, SnapshotType: SnapshotFull, Bundle: bundle, ArchiveSigner: svc.ArchiveSigner})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "b.iab")
	if err := os.WriteFile(path, made.Bytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if holdsTheMessagingKeys(path) {
		t.Fatal("a copy with only the note is taken for one with the messaging keys")
	}
}
