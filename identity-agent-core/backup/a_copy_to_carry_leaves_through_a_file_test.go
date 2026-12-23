package backup

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// leftOfACopyToCarry lists the working folders a copy to carry is written
// in that are in dir now.
func leftOfACopyToCarry(dir string) []string {
	left, _ := filepath.Glob(filepath.Join(dir, leavingPrefix+"*"))
	return left
}

// sizeOfWorkingFiles is how many bytes the working folders of a copy to
// carry and of database snapshots hold in dir now.
func sizeOfWorkingFiles(dir string) int64 {
	var total int64
	for _, prefix := range []string{leavingPrefix, snapshotPrefix} {
		folders, _ := filepath.Glob(filepath.Join(dir, prefix+"*"))
		for _, folder := range folders {
			entries, _ := os.ReadDir(folder)
			for _, e := range entries {
				if info, err := e.Info(); err == nil {
					total += info.Size()
				}
			}
		}
	}
	return total
}

// A copy to carry of a data directory of 48 MiB, sealed to three owners, is
// made, checked and handed over having allocated well under a tenth of that
// in all: no file, database or the archive itself is ever held whole.
func TestACopyToCarryOfALargeDataDirectoryIsNeverHeldInMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a data directory of 48 MiB")
	}
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	_, second := anotherOwner(t, 21)
	_, third := anotherOwner(t, 22)
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], second, third)
	const size = 48 << 20
	aLargeDataDirectory(t, svc.DataDir, size)

	var err error
	var sent int64
	allocated := allocatedDuring(func() {
		var c *ACopyToCarry
		if c, err = svc.ExportForTheOwnersDevice(NobodyAsked); err != nil {
			return
		}
		defer c.Close()
		sent, err = c.WriteTo(io.Discard)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a copy to carry of %d MiB allocated %.1f MiB", size>>20, float64(allocated)/(1<<20))
	if allocated > size/10 {
		t.Fatalf("a copy to carry of a data directory of %d MiB allocated %.1f MiB: it held the directory in memory",
			size>>20, float64(allocated)/(1<<20))
	}
	if sent < size {
		t.Fatalf("%d bytes were handed over for a directory of %d", sent, size)
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("the copy left %v", left)
	}
}

// rowsOf is how many rows a database's table b holds and the bytes in them.
func rowsOf(t *testing.T, path string) (rows, total int64) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(v)), 0) FROM b`).Scan(&rows, &total); err != nil {
		t.Fatal(err)
	}
	return rows, total
}

// What is handed over is the archive every restore reads: its length and
// digest are those named, the opener a restore uses opens it with an owner's
// words, every file comes back byte for byte, and the database comes back
// with every row, those not yet checkpointed included.
func TestACopyToCarryOpensAsAnyArchive(t *testing.T) {
	svc, _ := anOwnedService(t)
	wrote := aLargeDataDirectory(t, svc.DataDir, 4<<20)
	wantRows, wantBytes := rowsOf(t, filepath.Join(svc.DataDir, "a-large.db"))

	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	size, digest := c.Size, c.Digest
	raw := theBytesOf(t, c)
	if int64(len(raw)) != size {
		t.Fatalf("%d bytes were handed over and %d named", len(raw), size)
	}
	if got, _ := DigestSection(raw); got != digest {
		t.Fatal("the digest named is not the digest of the bytes handed over")
	}
	opened, err := OpenSigned(raw, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatalf("the copy does not open as a restore opens it: %v", err)
	}
	if !OnlyOwnersCanOpen(*opened.Manifest) || opened.Manifest.SnapshotType != SnapshotFull {
		t.Fatalf("handed over a %s archive with slots %+v", opened.Manifest.SnapshotType, opened.Manifest.KeySlots)
	}
	if _, _, err := OpenArchive(raw, OpenRequest{BIP39Seed: theMachinesSeed()}); err == nil {
		t.Fatal("the machine's own seed opens the copy")
	}
	for rel, want := range wrote {
		got, ok := opened.Bundle.Sections[FileSectionPrefix+filepath.ToSlash(rel)]
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s did not come back as it was", rel)
		}
	}
	db, ok := opened.Bundle.Sections[FileSectionPrefix+"a-large.db"]
	if !ok {
		t.Fatal("the database was not carried")
	}
	back := filepath.Join(t.TempDir(), "back.db")
	if err := os.WriteFile(back, db, 0o600); err != nil {
		t.Fatal(err)
	}
	if rows, total := rowsOf(t, back); rows != wantRows || total != wantBytes {
		t.Fatalf("the database came back with %d rows of %d bytes, and held %d of %d", rows, total, wantRows, wantBytes)
	}
	// Nothing of the writing is left.
	snaps, _ := filepath.Glob(filepath.Join(svc.DataDir, snapshotPrefix+"*"))
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 || len(snaps) > 0 {
		t.Fatalf("the copy left %v %v", left, snaps)
	}
}

// With several owners, each one's key opens the copy, and nobody else's.
func TestEveryOwnersKeyOpensACopyToCarry(t *testing.T) {
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	secondSeed, second := anotherOwner(t, 21)
	thirdSeed, third := anotherOwner(t, 22)
	strangerSeed, _ := anotherOwner(t, 23)
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], second, third)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)

	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	raw := theBytesOf(t, c)
	for who, seed := range map[string][]byte{"the founder": founder, "the second owner": secondSeed, "the third owner": thirdSeed} {
		if _, err := OpenSigned(raw, OpenRequest{BIP39Seed: seed}); err != nil {
			t.Fatalf("%s cannot open the copy: %v", who, err)
		}
	}
	if _, _, err := OpenArchive(raw, OpenRequest{BIP39Seed: strangerSeed}); err == nil {
		t.Fatal("somebody who is not an owner opens the copy")
	}
}

// Owners changed while the copy is made: what is handed over is sealed to
// the owners there are now, made once more for them. Changed again while
// that one is made, nothing is handed over and nothing is left.
func TestACopyToCarryIsSealedToTheOwnersThereAreWhenItLeaves(t *testing.T) {
	svc, _ := anOwnedService(t)
	cfg, _ := svc.LoadConfig()
	first := cfg.SealToPublicKeysB64[0]
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	secondSeed, second := anotherOwner(t, 21)
	_, third := anotherOwner(t, 22)

	changes := 0
	whileACopyToCarryWaits = func(stage, _ string) {
		if stage != "written" {
			return
		}
		changes++
		if changes == 1 {
			// The founder is removed and another owner brought in.
			svc.sealsToNow(t, second)
		}
	}
	t.Cleanup(func() { whileACopyToCarryWaits = nil })
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	raw := theBytesOf(t, c)
	if changes != 2 {
		t.Fatalf("the copy was made %d time(s), want twice", changes)
	}
	if _, err := OpenSigned(raw, OpenRequest{BIP39Seed: secondSeed}); err != nil {
		t.Fatalf("the owner brought in cannot open what was handed over: %v", err)
	}
	if _, _, err := OpenArchive(raw, OpenRequest{BIP39Seed: founder}); err == nil {
		t.Fatal("the owner removed opens what was handed over")
	}

	// Changed at every making.
	flip := []string{first, third}
	whileACopyToCarryWaits = func(stage, _ string) {
		if stage == "written" {
			changes++
			svc.sealsToNow(t, flip[changes%2])
		}
	}
	if c, err := svc.ExportForTheOwnersDevice(NobodyAsked); !errors.Is(err, ErrTheOwnersChangedMeanwhile) {
		if c != nil {
			c.Close()
		}
		t.Fatalf("a copy sealed to the owners before was handed over: %v", err)
	}
	if RefusalCode(ErrTheOwnersChangedMeanwhile) != CodeTheOwnersChanged {
		t.Fatal("the refusal has no code")
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("a copy not handed over left %v", left)
	}
}

// measuringWriter measures the working files at every piece written.
type measuringWriter struct {
	w    io.Writer
	dir  string
	most *int64
}

func (m measuringWriter) Write(p []byte) (int, error) {
	n, err := m.w.Write(p)
	if now := sizeOfWorkingFiles(m.dir); now > *m.most {
		*m.most = now
	}
	return n, err
}

// While a copy to carry is made, the volume never holds more of it than one
// archive and the snapshot of the largest database: nothing joins header and
// body in a second file.
func TestACopyToCarryNeedsRoomForOneArchive(t *testing.T) {
	svc, _ := anOwnedService(t)
	const size = 8 << 20
	aLargeDataDirectory(t, svc.DataDir, size)
	_, largest, err := svc.Collector().whatACopyCarries()
	if err != nil || largest < size/8 {
		t.Fatalf("the largest database was read as %d bytes: %v", largest, err)
	}
	var most int64
	aBodyKeptApartIsWrittenThrough = func(w io.Writer) io.Writer {
		return measuringWriter{w: w, dir: svc.DataDir, most: &most}
	}
	t.Cleanup(func() { aBodyKeptApartIsWrittenThrough = nil })
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if after := sizeOfWorkingFiles(svc.DataDir); after > most {
		most = after
	}
	if most < c.Size/2 {
		t.Fatalf("the working files were measured at %d bytes for an archive of %d: nothing was measured", most, c.Size)
	}
	if most > c.Size+largest {
		t.Fatalf("the working files held %d bytes; one archive (%d) and the largest snapshot (%d) are %d",
			most, c.Size, largest, c.Size+largest)
	}
	if needs := roomACopyNeeds(size, largest, 1); needs < most {
		t.Fatalf("the room asked for (%d) is less than the room used (%d)", needs, most)
	}
}

// keptCopies reads every copy kept in the exports folder, by name.
func keptCopies(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	kept := map[string][]byte{}
	entries, _ := os.ReadDir(filepath.Join(dir, "exports"))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".iab") {
			raw, err := os.ReadFile(filepath.Join(dir, "exports", e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			kept[e.Name()] = raw
		}
	}
	return kept
}

func sameCopies(a, b map[string][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for name, raw := range a {
		if !bytes.Equal(raw, b[name]) {
			return false
		}
	}
	return true
}

// thisMuchIsFree stands in for the volume's free room until the test ends.
func thisMuchIsFree(t *testing.T, free int64) {
	t.Helper()
	was := freeBytes
	freeBytes = func(string) (int64, error) { return free, nil }
	t.Cleanup(func() { freeBytes = was })
}

// fullAfter is a volume that takes so many bytes and then has no room.
type fullAfter struct {
	w    io.Writer
	left int
}

func (f *fullAfter) Write(p []byte) (int, error) {
	if len(p) > f.left {
		n, _ := f.w.Write(p[:f.left])
		f.left = 0
		return n, &os.PathError{Op: "write", Path: "body", Err: errAFullVolume}
	}
	f.left -= len(p)
	return f.w.Write(p)
}

// With no room for it, a copy to carry is refused before anything is
// written, with how much is needed and how much is free, and with a code. A
// volume that runs out part way gives the same answer. Either way nothing is
// left of it and the copies already kept are untouched.
func TestACopyToCarryWithNoRoomIsRefusedAndRemovesNothing(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	before := keptCopies(t, svc.DataDir)
	if len(before) != 1 {
		t.Fatalf("%d copies are kept, want the one just written", len(before))
	}

	// Before it is begun.
	const free = 1 << 20
	thisMuchIsFree(t, free)
	wrote := false
	aBodyKeptApartIsWrittenThrough = func(w io.Writer) io.Writer { wrote = true; return w }
	t.Cleanup(func() { aBodyKeptApartIsWrittenThrough = nil })
	_, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("a copy with no room for it: %v", err)
	}
	if noRoom.FreeBytes != free || noRoom.NeededBytes < 2<<20+roomKeptForOtherWriting {
		t.Fatalf("the refusal says %d needed and %d free", noRoom.NeededBytes, noRoom.FreeBytes)
	}
	if RefusalCode(err) != CodeNoRoomForACopy {
		t.Fatalf("the refusal's code is %q", RefusalCode(err))
	}
	if wrote || len(leftOfACopyToCarry(svc.DataDir)) > 0 {
		t.Fatal("something was written before the refusal")
	}
	if !sameCopies(before, keptCopies(t, svc.DataDir)) {
		t.Fatal("a copy that was kept was changed or removed to make room")
	}

	// Part way: the estimate said yes, and the volume filled all the same.
	thisMuchIsFree(t, 1<<40)
	aBodyKeptApartIsWrittenThrough = func(w io.Writer) io.Writer { return &fullAfter{w: w, left: 1 << 20} }
	_, err = svc.ExportForTheOwnersDevice(NobodyAsked)
	if !errors.As(err, &noRoom) || RefusalCode(err) != CodeNoRoomForACopy {
		t.Fatalf("a copy whose volume filled part way: %v", err)
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("a copy that ran out of room left %v", left)
	}
	if !sameCopies(before, keptCopies(t, svc.DataDir)) {
		t.Fatal("a copy that was kept was changed or removed by one that ran out of room")
	}

	// With room again, it is made.
	aBodyKeptApartIsWrittenThrough = nil
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// One byte of the file altered, before its first checks or between those and
// the last ones before it leaves: nothing is handed over, and nothing left.
func TestACopyToCarryChangedInItsFileIsNotHandedOver(t *testing.T) {
	for _, stage := range []string{"written", "checked"} {
		for _, where := range []string{"a byte of the body", "the last byte", "cut short", "a byte more"} {
			t.Run(stage+"/"+where, func(t *testing.T) {
				svc, _ := anOwnedService(t)
				aLargeDataDirectory(t, svc.DataDir, 1<<20)
				whileACopyToCarryWaits = func(at, body string) {
					if at != stage {
						return
					}
					raw, err := os.ReadFile(body)
					if err != nil {
						t.Error(err)
						return
					}
					switch where {
					case "a byte of the body":
						raw[len(raw)/2] ^= 1
					case "the last byte":
						raw[len(raw)-1] ^= 1
					case "cut short":
						raw = raw[:len(raw)-1]
					case "a byte more":
						raw = append(raw, 0)
					}
					if err := os.WriteFile(body, raw, 0o600); err != nil {
						t.Error(err)
					}
				}
				t.Cleanup(func() { whileACopyToCarryWaits = nil })
				c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
				if err == nil {
					c.Close()
					t.Fatal("a copy changed in its file was handed over")
				}
				if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
					t.Fatalf("a copy not handed over left %v", left)
				}
			})
		}
	}
}

// goesAway takes so many bytes and then is gone, as a caller that closed its
// connection is.
type goesAway struct{ left int }

func (g *goesAway) Write(p []byte) (int, error) {
	if len(p) > g.left {
		n := g.left
		g.left = 0
		return n, io.ErrClosedPipe
	}
	g.left -= len(p)
	return len(p), nil
}

// Whoever asked goes away part way through: the file is removed when the
// copy is closed, and the next one asked for is made and handed over whole.
func TestACopyToCarryWhoseCallerGoesAwayLeavesNothing(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)
	c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	if len(leftOfACopyToCarry(svc.DataDir)) != 1 {
		t.Fatal("the copy does not wait in a working folder of its own")
	}
	if n, err := c.WriteTo(&goesAway{left: 1 << 20}); err == nil || n >= c.Size {
		t.Fatalf("a caller that went away took %d of %d bytes: %v", n, c.Size, err)
	}
	c.Close()
	c.Close()
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("a copy whose caller went away left %v", left)
	}
	next, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSigned(theBytesOf(t, next), OpenRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("the next copy does not open: %v", err)
	}
}

// A copy to carry asked for while the copy kept on this device is written:
// both are made, one after the other, and neither removes the other's file.
// The copy kept here removes every half-written file in its own folder, which
// is why a copy to carry is not written there.
func TestACopyToCarryAndTheCopyKeptHereDoNotTakeEachOthersFiles(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 2<<20)

	// One waits to be handed over while three copies are written here.
	waiting, err := svc.ExportForTheOwnersDevice(NobodyAsked)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for _, name := range []string{"kept-1.iab", "kept-2.iab", "kept-3.iab"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); err != nil {
				errs <- err
			}
		}()
	}
	wg.Add(1)
	var beside []byte
	go func() {
		defer wg.Done()
		c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
		if err != nil {
			errs <- err
			return
		}
		defer c.Close()
		var sent bytes.Buffer
		if _, err := c.WriteTo(&sent); err != nil {
			errs <- err
		}
		beside = sent.Bytes()
	}()
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	for who, raw := range map[string][]byte{"the copy that waited": theBytesOf(t, waiting), "the copy made beside them": beside} {
		if _, err := OpenSigned(raw, OpenRequest{Mnemonic: testMnemonic}); err != nil {
			t.Fatalf("%s does not open: %v", who, err)
		}
	}
	if kept := keptCopies(t, svc.DataDir); len(kept) != ExportsKept {
		t.Fatalf("%d copies are kept here, want %d", len(kept), ExportsKept)
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("left %v", left)
	}
}

// The folder a copy to carry is written in is never inside an archive, and
// what a process that was stopped left of one is removed at the next start,
// never while this process is still using it.
func TestTheFolderACopyToCarryIsWrittenInIsNeverCarriedAndIsSweptUp(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	left := filepath.Join(svc.DataDir, leavingPrefix+"left")
	live := filepath.Join(svc.DataDir, leavingPrefix+"live")
	for _, dir := range []string{left, live} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "body"), []byte("a sealed body nobody will send"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	inUse(live)
	defer noLongerInUse(live)

	for _, rel := range []string{leavingPrefix + "left/body", "nested/" + leavingPrefix + "x/body", whatIsUnderWayFile} {
		if skipReason(filepath.FromSlash(rel)) == "" {
			t.Errorf("%s would be carried in a backup", rel)
		}
	}
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(svc.DataDir, "exports", "kept-1.iab"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenSigned(raw, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	for name := range opened.Bundle.Sections {
		if strings.Contains(name, leavingPrefix) || strings.Contains(name, whatIsUnderWayFile) {
			t.Fatalf("the archive carries %s", name)
		}
	}

	SweepUpAbandoned(svc.DataDir)
	if _, err := os.Stat(left); err != nil {
		t.Fatal("the sweep during a run took a working folder under an hour old")
	}
	SweepUpEveryAbandoned(svc.DataDir)
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Fatal("the sweep at a start left what a stopped copy to carry left")
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatal("the sweep at a start took a working folder still in use")
	}
}

// A copy to carry and the copy kept on this device are made one at a time:
// while one is being written the other waits, and is made when it is done.
func TestACopyToCarryWaitsWhileTheCopyKeptHereIsWritten(t *testing.T) {
	svc, _ := anOwnedService(t)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)

	// The copy kept here is being written.
	copyOnThisDevice.Lock()
	done := make(chan error, 1)
	go func() {
		c, err := svc.ExportForTheOwnersDevice(NobodyAsked)
		if err == nil {
			c.Close()
		}
		done <- err
	}()
	// It is not begun: nothing says one is under way. Without the wait it
	// is recorded as begun within a few milliseconds.
	began := time.Now()
	for time.Since(began) < 2*time.Second {
		if _, err := os.Stat(filepath.Join(svc.DataDir, "backup_under_way.json")); err == nil {
			copyOnThisDevice.Unlock()
			t.Fatalf("a copy to carry was begun %s into the writing of the copy kept here", time.Since(began))
		}
		select {
		case err := <-done:
			copyOnThisDevice.Unlock()
			t.Fatalf("a copy to carry was made beside the copy being written here: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}
	copyOnThisDevice.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the copy to carry that waited was not made: %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the copy to carry that waited was never made")
	}
}
