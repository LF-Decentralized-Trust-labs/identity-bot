package backup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	_ "modernc.org/sqlite"
)

// The payload written a section at a time is, byte for byte, the one
// SerializePayloadBundle writes, which is what every restore reads: names
// that JSON must escape, a section with nothing in it, and data of every
// length modulo three, which base64 pads differently.
func TestAPayloadWrittenASectionAtATimeIsTheOneSerialised(t *testing.T) {
	bundle := &PayloadBundle{Sections: map[string][]byte{}, Ordered: []PayloadSection{}}
	for i, name := range []string{"identity_state", `a "quoted" <name> & more`, "file:dir/ünïcode.json", "empty", "x"} {
		data := make([]byte, i*7+i%3)
		rand.Read(data)
		bundle.addSection(name, data)
	}
	var w bytes.Buffer
	p := newPayloadWriter(&w)
	for _, s := range bundle.Ordered {
		if err := p.addSection(s.Name, s.Data); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.close(); err != nil {
		t.Fatal(err)
	}
	want, err := SerializePayloadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(w.Bytes(), want) {
		t.Fatalf("written a section at a time:\n%s\nserialised:\n%s", w.Bytes(), want)
	}
	back, err := DeserializePayloadBundle(w.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range bundle.Ordered {
		if back.Ordered[i].Name != s.Name || !bytes.Equal(back.Ordered[i].Data, s.Data) {
			t.Fatalf("section %q did not read back", s.Name)
		}
		if p.sections[i].DigestBlake3QB64 != DigestSectionMust(s.Data) || p.sections[i].SizePlaintext != len(s.Data) {
			t.Fatalf("section %q is described wrongly: %+v", s.Name, p.sections[i])
		}
	}

	var none bytes.Buffer
	empty := newPayloadWriter(&none)
	if err := empty.close(); err != nil {
		t.Fatal(err)
	}
	if want, _ := SerializePayloadBundle(&PayloadBundle{Ordered: []PayloadSection{}}); !bytes.Equal(none.Bytes(), want) {
		t.Fatalf("an empty payload is %q, serialised %q", none.Bytes(), want)
	}
}

// aLargeDataDirectory fills dir with size bytes nobody can compress: one
// large file, several smaller ones, and a database. It answers what it wrote,
// by path relative to dir.
func aLargeDataDirectory(t *testing.T, dir string, size int) map[string][]byte {
	t.Helper()
	wrote := map[string][]byte{}
	write := func(rel string, n int) {
		data := make([]byte, n)
		rand.Read(data)
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		wrote[rel] = data
	}
	write("a-large-file.bin", size/2)
	for i := 0; i < 4; i++ {
		write(filepath.Join("kept-by-something", "part-"+string(rune('a'+i))+".bin"), size/16)
	}
	// A database of a quarter of the size, left open and not checkpointed.
	db, err := sql.Open("sqlite", filepath.Join(dir, "a-large.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; CREATE TABLE b (v BLOB)`); err != nil {
		t.Fatal(err)
	}
	row := make([]byte, 64<<10)
	for i := 0; i < size/4/len(row); i++ {
		rand.Read(row)
		if _, err := db.Exec(`INSERT INTO b (v) VALUES (?)`, row); err != nil {
			t.Fatal(err)
		}
	}
	return wrote
}

// allocatedDuring is how many bytes were allocated while f ran: an upper
// bound on how much more memory it ever held at once.
func allocatedDuring(f func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	f()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

// A copy of a data directory of 48 MiB is written, checked, reopened with
// the words and put in place having allocated well under a tenth of that in
// all: no file, database or the archive itself is ever held whole. A copy
// that held them allocated several times the directory.
func TestACopyOfALargeDataDirectoryIsNeverHeldInMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a data directory of 48 MiB")
	}
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	const size = 48 << 20
	aLargeDataDirectory(t, svc.DataDir, size)

	var err error
	allocated := allocatedDuring(func() {
		_, err = svc.WriteACopyOnThisDevice(testMnemonic, "", "", "large.iab", nil)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a copy of %d MiB allocated %.1f MiB", size>>20, float64(allocated)/(1<<20))
	if allocated > size/10 {
		t.Fatalf("a copy of a data directory of %d MiB allocated %.1f MiB: it held the directory in memory",
			size>>20, float64(allocated)/(1<<20))
	}
	info, err := os.Stat(filepath.Join(svc.DataDir, "exports", "large.iab"))
	if err != nil || info.Size() < size {
		t.Fatalf("the copy is not there whole: %v", err)
	}
}

// The copy written to this device is opened by the opener every restore
// uses, and holds every file and database as it is on the device.
func TestACopyWrittenASectionAtATimeOpensAsAnyArchive(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	wrote := aLargeDataDirectory(t, svc.DataDir, 4<<20)
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(svc.DataDir, "exports", "kept-1.iab"))
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenSigned(raw, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatalf("the copy does not open as a restore opens it: %v", err)
	}
	for rel, want := range wrote {
		got, ok := opened.Bundle.Sections[FileSectionPrefix+filepath.ToSlash(rel)]
		if !ok || !bytes.Equal(got, want) {
			t.Fatalf("%s did not come back as it was", rel)
		}
	}
	if _, ok := opened.Bundle.Sections[FileSectionPrefix+"a-large.db"]; !ok {
		t.Fatal("the database was not carried")
	}
	// Nothing of the writing is left beside it.
	left, _ := filepath.Glob(filepath.Join(svc.DataDir, "exports", "*"+archiveBeingWritten))
	snaps, _ := filepath.Glob(filepath.Join(svc.DataDir, snapshotPrefix+"*"))
	if len(left) > 0 || len(snaps) > 0 {
		t.Fatalf("the copy left %v %v", left, snaps)
	}
}

// A copy that fails part way, here because a section cannot be read, leaves
// no archive at its name, keeps the copy that was there, and leaves nothing
// of itself behind.
func TestACopyThatFailsPartWayLeavesTheOneBefore(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(svc.DataDir, "exports", "kept-1.iab")
	before, _ := os.ReadFile(path)

	// A directory where a file was is read as a file by nothing: make the
	// sweep meet a file it may not open.
	locked := filepath.Join(svc.DataDir, "cannot-be-read.json")
	if err := os.WriteFile(locked, []byte("{}"), 0o000); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(locked); err == nil {
		f.Close()
		t.Skip("this user reads files whatever their mode")
	}
	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err == nil {
		t.Fatal("a copy that could not read a file was written")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("the copy that was there was changed by one that failed")
	}
	left, _ := filepath.Glob(filepath.Join(svc.DataDir, "exports", "*"+archiveBeingWritten))
	if len(left) > 0 {
		t.Fatalf("a copy that failed left %v", left)
	}
}

// What a copy killed part way leaves (an archive half written, and the
// snapshot of a database) is not read as an archive, and is removed: the
// archive by the next copy, the snapshot at the next start, however recent.
func TestWhatACopyKilledPartWayLeftIsRemoved(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	exports := filepath.Join(svc.DataDir, "exports")
	if err := os.MkdirAll(exports, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kept-1.iab.body" + archiveBeingWritten, "kept-1.iab" + archiveBeingWritten} {
		if err := os.WriteFile(filepath.Join(exports, name), []byte("IAB1 cut short"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	snap := filepath.Join(svc.DataDir, snapshotPrefix+"left")
	if err := os.MkdirAll(snap, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snap, "identity.db"), []byte("an unencrypted copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	// One this process is still writing is never taken.
	live := filepath.Join(svc.DataDir, snapshotPrefix+"live")
	if err := os.MkdirAll(live, 0o700); err != nil {
		t.Fatal(err)
	}
	inUse(live)
	defer noLongerInUse(live)

	if newestExportName(exports) != "" {
		t.Fatal("an archive half written is read as a copy")
	}
	SweepUpAbandoned(svc.DataDir)
	if _, err := os.Stat(snap); err != nil {
		t.Fatal("the sweep during a run took a working directory under an hour old")
	}
	SweepUpEveryAbandoned(svc.DataDir)
	if _, err := os.Stat(snap); !os.IsNotExist(err) {
		t.Fatal("the sweep at a start left a working directory a stopped copy left")
	}
	if _, err := os.Stat(live); err != nil {
		t.Fatal("the sweep at a start took a working directory still in use")
	}

	if _, err := svc.WriteACopyOnThisDevice(testMnemonic, "", "", "kept-1.iab", nil); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(exports)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), archiveBeingWritten) {
			t.Fatalf("the next copy left %s", e.Name())
		}
	}
}

// An archive on disk changed after it was written, anywhere, or cut short,
// fails the checks it is put in place after: its identity's signature over
// the body's digest, and reopening it with the words.
func TestAnArchiveOnDiskChangedAfterItWasWrittenIsNotPutInPlace(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	aLargeDataDirectory(t, svc.DataDir, 1<<20)
	dest := filepath.Join(svc.DataDir, "exports", "x.iab")
	c := svc.Collector()
	opts := DefaultCollectOptions([]string{TierCritical, TierImportant, TierFull})
	seed, err := MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	req := ExportRequest{BIP39Seed: seed, Tiers: opts.Tiers, SnapshotType: SnapshotFull, ArchiveSigner: svc.ArchiveSigner}
	result, err := c.createArchiveOnDisk(dest, opts, req)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyArchiveOpens(result, req, nil); err != nil {
		t.Fatalf("the archive as written does not reopen: %v", err)
	}
	good, err := os.ReadFile(result.onDisk)
	if err != nil {
		t.Fatal(err)
	}
	headLen := 8 + int(uint32(good[4])<<24|uint32(good[5])<<16|uint32(good[6])<<8|uint32(good[7]))

	for name, change := range map[string]func([]byte) []byte{
		"a byte of the body":       func(b []byte) []byte { b[headLen+100] ^= 1; return b },
		"the tag":                  func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"the body cut short":       func(b []byte) []byte { return b[:len(b)-1] },
		"the body cut to a block":  func(b []byte) []byte { return b[:headLen+16] },
		"a byte of the header":     func(b []byte) []byte { b[headLen-3] ^= 1; return b },
		"the header's length word": func(b []byte) []byte { b[7] ^= 1; return b },
	} {
		if err := os.WriteFile(result.onDisk, change(bytes.Clone(good)), 0o600); err != nil {
			t.Fatal(err)
		}
		_, serr := checkTheIdentitySignedIn(theFinishedArchive(result), nil, svc.ArchiveSigner)
		verr := verifyArchiveOpens(result, req, nil)
		if serr == nil && verr == nil {
			t.Fatalf("an archive with %s changed passed both checks", name)
		}
		if name != "a byte of the header" && name != "the header's length word" && verr == nil {
			t.Fatalf("an archive with %s changed reopened", name)
		}
	}
	os.Remove(result.onDisk)
}

// The payload of an archive on disk is read back section by section against
// the header, as a payload held whole is (ValidateSections): a section
// renamed, reordered, missing, added, changed or cut, or anything after the
// end, is refused, and the payload as written is taken.
func TestAPayloadIsReadBackAgainstItsHeader(t *testing.T) {
	bundle := &PayloadBundle{Sections: map[string][]byte{}, Ordered: []PayloadSection{}}
	for i, name := range []string{"identity_state", `a "quoted" \ name`, "file:big.bin", "nil"} {
		var data []byte
		if name != "nil" {
			data = make([]byte, i*40000+i)
			rand.Read(data)
		}
		bundle.addSection(name, data)
	}
	var w bytes.Buffer
	p := newPayloadWriter(&w)
	for _, s := range bundle.Ordered {
		if err := p.addSection(s.Name, s.Data); err != nil {
			t.Fatal(err)
		}
	}
	p.close()
	if want, _ := SerializePayloadBundle(bundle); !bytes.Equal(w.Bytes(), want) {
		t.Fatal("the payload with a section of no data is not the one serialised")
	}
	read := func(payload []byte, want []SectionMeta) error {
		return theSectionsAreTheHeaders(bufio.NewReaderSize(bytes.NewReader(payload), 16), want)
	}
	if err := read(w.Bytes(), p.sections); err != nil {
		t.Fatalf("the payload as written is refused: %v", err)
	}
	if err := read([]byte("[]"), nil); err != nil {
		t.Fatalf("an empty payload is refused: %v", err)
	}
	renamed := append([]SectionMeta(nil), p.sections...)
	renamed[1].Name = "other"
	swapped := append([]SectionMeta(nil), p.sections...)
	swapped[0], swapped[2] = swapped[2], swapped[0]
	resized := append([]SectionMeta(nil), p.sections...)
	resized[2].SizePlaintext++
	changed := bytes.Clone(w.Bytes())
	changed[bytes.Index(changed, []byte("file:big.bin"))+40] ^= 1
	for name, c := range map[string]struct {
		payload []byte
		want    []SectionMeta
	}{
		"a name":              {w.Bytes(), renamed},
		"the order":           {w.Bytes(), swapped},
		"a size":              {w.Bytes(), resized},
		"a section missing":   {w.Bytes(), append(append([]SectionMeta(nil), p.sections...), p.sections[0])},
		"a section added":     {w.Bytes(), p.sections[:3]},
		"a byte of the data":  {changed, p.sections},
		"the payload cut":     {w.Bytes()[:w.Len()-5], p.sections},
		"bytes after the end": {append(bytes.Clone(w.Bytes()), ' '), p.sections},
	} {
		if err := read(c.payload, c.want); err == nil {
			t.Fatalf("a payload with %s changed was taken", name)
		}
	}
}
