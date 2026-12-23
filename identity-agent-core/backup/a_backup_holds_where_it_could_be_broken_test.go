package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// threeCopiesFromWhenThreeWereKept leaves a device holding three listed
// copies of its own, oldest first, and answers the folder and a whole one.
func threeCopiesFromWhenThreeWereKept(t *testing.T, svc *Service) (dir string, whole []byte) {
	t.Helper()
	aLargeDataDirectory(t, svc.DataDir, 1<<20)
	for _, name := range []string{"kept-1.iab", "kept-2.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	dir = filepath.Join(svc.DataDir, "exports")
	whole, err := os.ReadFile(filepath.Join(dir, "kept-1.iab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kept-0.iab"), whole, 0o600); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal([]string{"kept-0.iab", "kept-1.iab", "kept-2.iab"})
	if err := os.WriteFile(filepath.Join(dir, exportLedger), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, whole
}

// A device that holds three copies of which only the oldest reads back whole
// keeps it, whatever is asked for with no room: a copy counts as kept only
// when its file is whole, and the last whole one is never removed.
func TestTheOnlyCopyThatReadsBackWholeIsNeverRemovedToBringADeviceToTwo(t *testing.T) {
	for _, how := range []string{"a copy on the device", "an owner's copy", "a run to the destinations"} {
		t.Run(how, func(t *testing.T) {
			svc, _ := anOwnedService(t)
			dir, whole := threeCopiesFromWhenThreeWereKept(t, svc)
			// The newest two are damaged: one cut to half, one empty.
			if err := os.Truncate(filepath.Join(dir, "kept-1.iab"), int64(len(whole)/2)); err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(filepath.Join(dir, "kept-2.iab"), 0); err != nil {
				t.Fatal(err)
			}
			thisMuchIsFree(t, 1<<20)
			var err error
			switch how {
			case "a copy on the device":
				_, err = svc.WriteACopyOnThisDevice("", "", "", "kept-3.iab", nil)
			case "an owner's copy":
				_, err = svc.ExportForTheOwnersDevice(NobodyAsked)
			default:
				_, err = svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
			}
			var noRoom *ErrNoRoomForACopy
			if !errors.As(err, &noRoom) {
				t.Fatalf("want the refusal for no room, got %v", err)
			}
			if got, rerr := os.ReadFile(filepath.Join(dir, "kept-0.iab")); rerr != nil || len(got) != len(whole) {
				t.Fatalf("the only copy that read back whole is gone or changed: %v", rerr)
			}
			if len(noRoom.Removed) != 0 || !strings.Contains(err.Error(), "Nothing was removed") {
				t.Fatalf("nothing was removed, and the refusal says: %v", err)
			}
		})
	}
}

// A device that holds three whole copies is brought to the newest two before
// room is asked for, and a refusal that follows says which was removed.
func TestARefusalForNoRoomSaysWhatWasRemovedFirst(t *testing.T) {
	svc, _ := anOwnedService(t)
	dir, _ := threeCopiesFromWhenThreeWereKept(t, svc)
	thisMuchIsFree(t, 1<<20)
	_, err := svc.WriteACopyOnThisDevice("", "", "", "kept-3.iab", nil)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("want the refusal for no room, got %v", err)
	}
	if len(noRoom.Removed) != 1 || noRoom.Removed[0] != "kept-0.iab" {
		t.Fatalf("the refusal names %v as removed, want the oldest", noRoom.Removed)
	}
	if strings.Contains(err.Error(), "Nothing was removed") || !strings.Contains(err.Error(), "kept-0.iab") {
		t.Fatalf("a copy was removed and the refusal says: %v", err)
	}
	for _, name := range []string{"kept-1.iab", "kept-2.iab"} {
		if !readsBackWhole(filepath.Join(dir, name)) {
			t.Fatalf("%s, one of the newest two, is gone or not whole", name)
		}
	}
	if _, serr := os.Stat(filepath.Join(dir, "kept-0.iab")); serr == nil {
		t.Fatal("the oldest of three whole copies is still there")
	}
}

// A copy is listed before it is made. So one that was put in its place by a
// device that stopped before recording it is found again, counted, and
// removed in its turn; and a name listed whose copy never was made counts
// for nothing.
func TestACopyPlacedAndNeverRecordedIsStillCounted(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(svc.DataDir, "exports")
	whole, _ := os.ReadFile(filepath.Join(dir, "kept-1.iab"))

	// One that is refused has been listed, and is no copy.
	was := freeBytes
	freeBytes = func(string) (int64, error) { return 1 << 20, nil }
	_, err := svc.WriteACopyOnThisDevice("", "", "", "placed.iab", nil)
	freeBytes = was
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("want the refusal for no room, got %v", err)
	}
	var listed []string
	raw, _ := os.ReadFile(filepath.Join(dir, exportLedger))
	json.Unmarshal(raw, &listed)
	if strings.Join(listed, " ") != "kept-1.iab placed.iab" {
		t.Fatalf("before a copy is made the list is %v, want it to name the copy to come", listed)
	}
	if name := newestExportName(dir); name != "kept-1.iab" {
		t.Fatalf("a name listed with no file is taken for the newest copy: %q", name)
	}

	// The device stopped just after the copy was put in its place.
	if err := os.WriteFile(filepath.Join(dir, "placed.iab"), whole, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kept-2.iab", "kept-3.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	kept := keptCopies(t, svc.DataDir)
	if _, there := kept["placed.iab"]; there || len(kept) != ExportsKept {
		t.Fatalf("after two more copies the device holds %d, the one never recorded among them: %v", len(kept), there)
	}
}

// Two runs to the destinations asked for at once are made one after the
// other, and each archive in the folder opens: none is written over another
// under one temporary name.
func TestRunsToTheDestinationsAskedForAtOnceEachLeaveAnArchiveThatOpens(t *testing.T) {
	svc, folder := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	if _, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer); err != nil {
		t.Fatal(err)
	}
	var together, most int
	var mu sync.Mutex
	betweenTheTwoPasses = func() {
		mu.Lock()
		together++
		if together > most {
			most = together
		}
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		together--
		mu.Unlock()
	}
	t.Cleanup(func() { betweenTheTwoPasses = nil })
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer); err != nil {
				t.Errorf("a run to the destinations: %v", err)
			}
		}()
	}
	wg.Wait()
	if most > 1 {
		t.Fatalf("%d runs to the destinations were under way at once", most)
	}
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	entries, _ := os.ReadDir(folder)
	for _, e := range entries {
		raw, _ := os.ReadFile(filepath.Join(folder, e.Name()))
		if _, _, err := OpenArchive(raw, OpenRequest{BIP39Seed: founder}); err != nil {
			t.Errorf("%s in the folder does not open: %v", e.Name(), err)
		}
	}
}

// What a run that never ended left in a folder archives are written to is
// removed by a later run, once it has gone unwritten for an hour. One that
// may still be being written is left alone.
func TestWhatARunLeftBeingWrittenInAFolderIsRemovedByALaterRun(t *testing.T) {
	svc, folder := anOwnedService(t)
	old := filepath.Join(folder, "backup-full-20260101-000000.iab.1234"+archiveBeingWritten)
	fresh := filepath.Join(folder, "backup-full-20260102-000000.iab.5678"+archiveBeingWritten)
	for _, p := range []string{old, fresh} {
		if err := os.WriteFile(p, []byte("half an archive"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	longAgo := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, longAgo, longAgo); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("what a run left two hours ago is still in the folder")
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatal("a file that may still be being written was removed")
	}
	entries, _ := os.ReadDir(folder)
	for _, e := range entries {
		if e.Name() != filepath.Base(fresh) && strings.HasSuffix(e.Name(), archiveBeingWritten) {
			t.Fatalf("the run left %s in the folder", e.Name())
		}
	}
}

// Owners replaced while an archive for the destinations is being made: what
// was sent is sealed to the owners before, so one sealed to the owners now is
// owed at once, and is not left to the next day.
func TestOwnersReplacedDuringARunToTheDestinationsMakeAnotherOwedAtOnce(t *testing.T) {
	svc, folder := anOwnedService(t)
	if err := svc.ChangeConfig(func(c *Config) error { c.Enabled, c.ScheduleDaily = true, true; return nil }); err != nil {
		t.Fatal(err)
	}
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	secondSeed, second := anotherOwner(t, 21)
	whileACopyToCarryWaits = func(stage, _ string) {
		if stage == "written" {
			svc.sealsToNow(t, second)
		}
	}
	t.Cleanup(func() { whileACopyToCarryWaits = nil })
	_, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
	whileACopyToCarryWaits = nil
	if err != nil {
		t.Fatal(err)
	}
	if !svc.ABackupIsDue(time.Now()) {
		t.Fatal("the destinations hold an archive sealed to the owners before, and nothing is owed")
	}
	time.Sleep(1100 * time.Millisecond)
	r, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
	if err != nil {
		t.Fatal(err)
	}
	sent := theArchiveSentTo(t, folder, r)
	if _, _, err := OpenArchive(sent, OpenRequest{BIP39Seed: secondSeed}); err != nil || r.SnapshotType != SnapshotFull {
		t.Fatalf("the run that was owed is %s, and the owner now opens it: %v", r.SnapshotType, err)
	}
	if _, _, err := OpenArchive(sent, OpenRequest{BIP39Seed: founder}); err == nil {
		t.Fatal("the owner who was replaced opens the archive made after")
	}
	if svc.ABackupIsDue(time.Now()) {
		t.Fatal("an archive sealed to the owners now was sent, and one is still owed")
	}
}

// The working folder of a copy to carry is left out of a backup where it is
// made, at the top of the data directory. A folder of that name anywhere
// else is somebody's data, and is carried.
func TestAFolderNamedLikeAWorkingFolderIsCarriedWhereItIsNotOne(t *testing.T) {
	if skipReason(leavingPrefix+"123/body") == "" {
		t.Fatal("the working folder of a copy to carry would be carried in a backup")
	}
	if why := skipReason("notes/" + leavingPrefix + "home/letter.txt"); why != "" {
		t.Fatalf("a person's folder is left out of every backup: %s", why)
	}
}

// A copy that is kept and is asked for again under its own name, and
// refused, stays where it was among the copies: the older one does not come
// to count as the newest.
func TestACopyAskedForAgainAndRefusedDoesNotMakeAnOlderOneTheNewest(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)
	for _, name := range []string{"kept-1.iab", "kept-2.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(svc.DataDir, "exports")
	thisMuchIsFree(t, 1<<20)
	_, err := svc.WriteACopyOnThisDevice("", "", "", "kept-1.iab", nil)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("want the refusal for no room, got %v", err)
	}
	if name := newestExportName(dir); name != "kept-2.iab" {
		t.Fatalf("after a refused request for the older copy the newest is %q, want kept-2.iab", name)
	}
}
