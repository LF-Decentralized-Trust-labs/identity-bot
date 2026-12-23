package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A backup that ends in a panic leaves the record that it began as it is,
// so a start that follows knows it never ended, and it leaves no file. One
// that finishes afterwards clears the record.
func TestABackupThatPanicsIsStillRecordedAsBegunAndLeavesNoFile(t *testing.T) {
	for name, c := range map[string]struct {
		kind string
		run  func(svc *Service) error
	}{
		"a copy to carry": {KindCopyToCarry, func(svc *Service) error {
			_, err := svc.ExportForTheOwnersDevice(NobodyAsked)
			return err
		}},
		"an archive for the destinations": {KindToDestinations, func(svc *Service) error {
			_, err := svc.exportWithReason("", "", "", "", []string{TierCritical}, ReasonDailyTimer)
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _ := anOwnedService(t)
			whileACopyToCarryWaits = func(stage, _ string) {
				if stage == "written" {
					panic("a fault in the making")
				}
			}
			t.Cleanup(func() { whileACopyToCarryWaits = nil })
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("the panic did not reach whoever asked")
					}
				}()
				c.run(svc)
			}()
			whileACopyToCarryWaits = nil
			if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
				t.Fatalf("the backup left %v", left)
			}
			if isInUse(filepath.Join(svc.DataDir, "anything")) {
				t.Fatal("a folder is still marked as in use")
			}
			var w whatIsUnderWay
			readJSON(t, svc.underWayPath(), &w)
			if w.UnderWay[c.kind] == "" {
				t.Fatalf("the record no longer says it began: %+v", w)
			}
			// A start that follows counts it as one that never ended.
			if stopped := startedAgain(svc).WhatDidNotFinish(); len(stopped) != 1 || stopped[0].Kind != c.kind {
				t.Fatalf("a start after it found %+v", stopped)
			}
		})
	}
}

// In the same process, one that finishes after one that panicked clears the
// record.
func TestABackupThatFinishesAfterOneThatPanickedClearsTheRecord(t *testing.T) {
	svc, _ := anOwnedService(t)
	whileACopyToCarryWaits = func(string, string) { panic("a fault in the making") }
	t.Cleanup(func() { whileACopyToCarryWaits = nil })
	func() {
		defer func() { recover() }()
		svc.ExportForTheOwnersDevice(NobodyAsked)
	}()
	whileACopyToCarryWaits = nil
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	var w whatIsUnderWay
	readJSON(t, svc.underWayPath(), &w)
	if len(w.UnderWay) != 0 {
		t.Fatalf("the record still says one is under way: %+v", w)
	}
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

// A device that holds three copies of its own, from when three were kept,
// is brought to the newest two before room is asked for, so the room the
// oldest took is there for the next. The newest is never removed.
func TestADeviceHoldingThreeCopiesKeepsTheNewestTwoBeforeRoomIsAskedFor(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	dir := filepath.Join(svc.DataDir, "exports")
	for _, name := range []string{"kept-1.iab", "kept-2.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	// A third, as a device that kept three holds: in the folder and on the
	// list, the oldest of them.
	older, err := os.ReadFile(filepath.Join(dir, "kept-1.iab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kept-0.iab"), older, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, exportLedger), []byte(`["kept-0.iab","kept-1.iab","kept-2.iab"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	newest, _ := os.ReadFile(filepath.Join(dir, "kept-2.iab"))

	// No room: the try is refused, and the device is at two all the same.
	thisMuchIsFree(t, 1<<20)
	_, err = svc.WriteACopyOnThisDevice("", "", "", "kept-3.iab", nil)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("with no room the copy ended with %v", err)
	}
	kept := keptCopies(t, svc.DataDir)
	if len(kept) != 2 || kept["kept-0.iab"] != nil || kept["kept-1.iab"] == nil || string(kept["kept-2.iab"]) != string(newest) {
		names := []string{}
		for n := range kept {
			names = append(names, n)
		}
		t.Fatalf("the device holds %v, want the newest two", names)
	}
	if newestExportName(dir) != "kept-2.iab" {
		t.Fatalf("the newest copy is said to be %q", newestExportName(dir))
	}
}

// Where it cannot be written that a backup began, one nobody asked for is
// not begun, and a person who asks is given the try.
func TestABackupNobodyAskedForIsNotBegunWhereItCannotBeRecorded(t *testing.T) {
	svc, _ := anOwnedService(t)
	was := writeWhatIsUnderWay
	writeWhatIsUnderWay = func(string, []byte) error { return errors.New("the volume takes nothing") }
	t.Cleanup(func() { writeWhatIsUnderWay = was })

	_, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if !errors.Is(err, ErrItCouldNotBeRecordedThatABackupBegan) {
		t.Fatalf("a copy nobody asked for ended with %v", err)
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("it wrote %v", left)
	}
	c, err := svc.ExportForTheOwnersDevice(APersonAsked)
	if err != nil {
		t.Fatalf("a person was refused: %v", err)
	}
	c.Close()
}

// A record somebody changed, with an entry that says nothing, is read as
// one without it.
func TestARecordWithAnEntryThatSaysNothingIsRead(t *testing.T) {
	svc, _ := anOwnedService(t)
	if err := os.WriteFile(svc.underWayPath(), []byte(`{"did_not_finish":{"owners_copy":null}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	svc = startedAgain(svc)
	if stopped := svc.WhatDidNotFinish(); len(stopped) != 0 {
		t.Fatalf("it lists %+v", stopped)
	}
	if _, err := svc.Status(); err != nil {
		t.Fatal(err)
	}
}

// A working folder is known as in use however its data directory is spelt.
func TestAWorkingFolderIsInUseHoweverItsDataDirectoryIsSpelt(t *testing.T) {
	dir := t.TempDir()
	spelt := dir + string(filepath.Separator) + "." + string(filepath.Separator) + "data"
	if err := os.MkdirAll(spelt, 0o700); err != nil {
		t.Fatal(err)
	}
	body, err := newBodyKeptApart(spelt)
	if err != nil {
		t.Fatal(err)
	}
	defer body.discard()
	if !isInUse(filepath.Join(spelt, filepath.Base(body.dir))) {
		t.Fatal("the folder a body is being written in is not known as in use")
	}
}
