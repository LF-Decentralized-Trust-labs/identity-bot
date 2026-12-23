package backup

import (
	"errors"
	"testing"
)

// cannotFindItsKeys is a signer whose key log cannot be read back: what it
// signs fails the check every archive has before it is put in place.
type cannotFindItsKeys struct{ ArchiveSigner }

func (cannotFindItsKeys) KeysAt(string) (KeyLogPlace, error) {
	return KeyLogPlace{}, errors.New("the key log cannot be read")
}

// The device keeps two copies of its own. A third removes the oldest, and
// only once the third is whole and has passed its checks: one that fails
// them removes nothing.
func TestAThirdCopyRemovesTheOldestOnlyAfterItPassesItsChecks(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)
	for _, name := range []string{"kept-1.iab", "kept-2.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	two := keptCopies(t, svc.DataDir)
	if len(two) != 2 {
		t.Fatalf("%d copies are kept after two were written", len(two))
	}

	// A third that is written and fails its checks.
	signer := svc.ArchiveSigner
	svc.ArchiveSigner = cannotFindItsKeys{signer}
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-3.iab", nil); err == nil {
		t.Fatal("a copy whose signature could not be checked was kept")
	}
	if !sameCopies(two, keptCopies(t, svc.DataDir)) {
		t.Fatal("a copy that failed its checks removed or changed one that was kept")
	}

	// A third that passes them.
	svc.ArchiveSigner = signer
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-3.iab", nil); err != nil {
		t.Fatal(err)
	}
	kept := keptCopies(t, svc.DataDir)
	if len(kept) != 2 || kept["kept-1.iab"] != nil || kept["kept-2.iab"] == nil || kept["kept-3.iab"] == nil {
		names := []string{}
		for n := range kept {
			names = append(names, n)
		}
		t.Fatalf("after a third copy the device keeps %v, want the newest two", names)
	}
}

// With no room for a second copy, the one good copy stays as it is and
// status says there was no room, until a copy is made again.
func TestWithNoRoomForASecondCopyTheOneKeptStaysAndStatusSaysSo(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	one := keptCopies(t, svc.DataDir)
	status, _ := svc.Status()
	madeAt := status.LastCopyOnDeviceAt
	if status.CopyOnDeviceHasNoRoom != nil || madeAt == "" {
		t.Fatalf("status before: %+v, copy made %q", status.CopyOnDeviceHasNoRoom, madeAt)
	}

	// Room for the archive once, and not for the two files it is written
	// through.
	data, largest, err := svc.Collector().whatACopyCarries()
	if err != nil {
		t.Fatal(err)
	}
	free := roomACopyNeeds(data, largest, 2) - 1
	if free < roomACopyNeeds(data, largest, 1) {
		t.Fatal("the case is not one with room for one file and not two")
	}
	thisMuchIsFree(t, free)
	_, err = svc.WriteACopyOnThisDevice("", "", "", "kept-2.iab", nil)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("a second copy with no room for it: %v", err)
	}
	if !sameCopies(one, keptCopies(t, svc.DataDir)) {
		t.Fatal("the copy that was kept was removed or changed to make room")
	}
	status, _ = svc.Status()
	if status.CopyOnDeviceHasNoRoom == nil || status.CopyOnDeviceHasNoRoom.FreeBytes != free ||
		status.CopyOnDeviceHasNoRoom.NeededBytes != noRoom.NeededBytes {
		t.Fatalf("status does not say there was no room: %+v", status.CopyOnDeviceHasNoRoom)
	}
	if status.LastCopyOnDeviceAt != madeAt {
		t.Fatal("status no longer names the copy that is kept")
	}
	// The Identity Agent's own try, when the copy is behind, is refused the
	// same way and removes nothing either.
	_, another := anotherOwner(t, 21)
	cfg, _ := svc.LoadConfig()
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], another)
	if wrote, err := svc.WriteACopyIfTheOneHereIsBehind("changed.iab", func() (string, error) { return "", nil }); wrote || !errors.As(err, &noRoom) {
		t.Fatalf("a copy owed with no room for it: wrote %v, %v", wrote, err)
	}
	if !sameCopies(one, keptCopies(t, svc.DataDir)) {
		t.Fatal("the copy that was kept was removed or changed to make room")
	}

	// With room again a copy is made, and status no longer says so.
	thisMuchIsFree(t, 1<<40)
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-2.iab", nil); err != nil {
		t.Fatal(err)
	}
	if status, _ = svc.Status(); status.CopyOnDeviceHasNoRoom != nil {
		t.Fatal("status still says there was no room after a copy was made")
	}
	if len(keptCopies(t, svc.DataDir)) != 2 {
		t.Fatal("the second copy is not kept beside the first")
	}
}
