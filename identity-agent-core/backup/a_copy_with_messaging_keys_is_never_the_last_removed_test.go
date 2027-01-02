package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave/seedwraptest"
)

// aKeysetIsMade gives the device one more messaging keyset.
func aKeysetIsMade(t *testing.T, svc *Service, name string) {
	t.Helper()
	if err := (keysetfiles.Files{DataDir: svc.DataDir}).Put(keysetfiles.Keyset{Name: name, Keys: json.RawMessage(`{"x_priv":"` + name + `"}`)}); err != nil {
		t.Fatal(err)
	}
}

// oneKeysetOpensNoMore empties the first sealed keyset that is not empty, as a
// device that lost its power leaves a file.
func oneKeysetOpensNoMore(t *testing.T, svc *Service) {
	t.Helper()
	files, err := keysetfiles.SealedFiles(svc.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, rel := range files {
		path := filepath.Join(svc.DataDir, rel)
		if raw, _ := os.ReadFile(path); len(raw) > 0 {
			if err := os.WriteFile(path, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
}

// nothingCanBeNoted has every record that is written beside the copies fail, as
// on a disk that fills at that moment.
func nothingCanBeNoted(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{whatEachCopyLacks, keptForItsKeys} {
		path := filepath.Join(dir, name)
		if at, err := os.Stat(path); err == nil && at.IsDir() {
			continue
		}
		os.Remove(path)
		if err := os.MkdirAll(filepath.Join(path, "in-the-way"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// theRecordIsNotWritten leaves what is recorded of the copies as it was before do.
func theRecordIsNotWritten(t *testing.T, dir string, do func()) {
	t.Helper()
	record := filepath.Join(dir, whatEachCopyLacks)
	before, err := os.ReadFile(record)
	do()
	if err != nil {
		os.Remove(record) // none was there, or a folder is in its way
	} else if err := os.WriteFile(record, before, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Whatever happens between one copy and the next, and in whatever order, no
// messaging keyset that a copy on the device held is lost with a copy: every order
// of two of eight events is gone through, and two more copies are made after it.
// Where the file system ignores letter case, a name in capitals is the same copy.
func TestNoOrderOfEventsRemovesTheLastCopyWithAMessagingKeyset(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	const depth = 2
	type run struct {
		svc  *Service
		dir  string
		n    int
		held map[string][]string // by copy, the keysets it was made with
	}
	write := func(t *testing.T, r *run, name string) {
		t.Helper()
		raw, _, err := (keysetfiles.Files{DataDir: r.svc.DataDir}).Together()
		if err != nil {
			t.Fatal(err)
		}
		var sets map[string]json.RawMessage
		_ = json.Unmarshal(raw, &sets)
		var with []string
		for keyset := range sets {
			with = append(with, keyset)
		}
		before := map[string][]string{}
		for n, keysets := range r.held {
			before[n] = keysets
		}
		_, err = r.svc.WriteACopyOnThisDevice("", "", "", name, nil)
		if err == nil {
			at, _ := os.Stat(filepath.Join(r.dir, name))
			for n := range r.held {
				if was, err := os.Stat(filepath.Join(r.dir, n)); err == nil && os.SameFile(was, at) {
					delete(r.held, n)
				}
			}
			r.held[name] = with
		} else if !errors.Is(err, ErrTheNameIsOfACopyThatIsKept) {
			t.Fatal(err)
		}
		for n := range r.held {
			if _, err := os.Stat(filepath.Join(r.dir, n)); err != nil {
				delete(r.held, n)
			}
		}
		for was, keysets := range before {
			for _, keyset := range keysets {
				found := false
				for _, now := range r.held {
					found = found || slices.Contains(now, keyset)
				}
				if !found {
					t.Fatalf("%s was the last copy with %s, and is gone; there are %v", was, keyset, r.held)
				}
			}
		}
	}
	next := func(r *run) string { r.n++; return fmt.Sprintf("copy-%02d.iab", r.n) }
	events := []struct {
		name string
		do   func(*testing.T, *run)
	}{
		{"a copy under the first name", func(t *testing.T, r *run) { write(t, r, "copy-01.iab") }},
		{"a copy under the first name in capitals", func(t *testing.T, r *run) { write(t, r, "COPY-01.iab") }},
		{"a new keyset", func(_ *testing.T, r *run) {
			r.n++
			name := fmt.Sprintf("EMore%02d", r.n)
			// Refused where the key they are sealed under has just failed.
			_ = keysetfiles.Files{DataDir: r.svc.DataDir}.Put(keysetfiles.Keyset{Name: name, Keys: json.RawMessage(`{"x_priv":"` + name + `"}`)})
		}},
		{"one keyset fails", func(t *testing.T, r *run) { oneKeysetOpensNoMore(t, r.svc) }},
		{"every keyset fails", func(t *testing.T, r *run) { theMessagingKeysOpenNoMore(t, r.svc) }},
		{"nothing can be noted", func(t *testing.T, r *run) { nothingCanBeNoted(t, r.dir) }},
		{"the record of one copy is not written, the keys fail later", func(t *testing.T, r *run) {
			// Refused where the key they are sealed under has just failed.
			_ = keysetfiles.Files{DataDir: r.svc.DataDir}.Put(keysetfiles.Keyset{Name: "ELate", Keys: json.RawMessage(`{"x_priv":"late"}`)})
			theRecordIsNotWritten(t, r.dir, func() { write(t, r, next(r)) })
			theMessagingKeysOpenNoMore(t, r.svc)
		}},
		{"the records are gone", func(t *testing.T, r *run) {
			os.RemoveAll(filepath.Join(r.dir, whatEachCopyLacks))
			os.RemoveAll(filepath.Join(r.dir, keptForItsKeys))
		}},
	}
	orders := 1
	for range depth {
		orders *= len(events)
	}
	for order := range orders {
		var chosen []int
		var names []string
		for i, rest := 0, order; i < depth; i, rest = i+1, rest/len(events) {
			chosen = append(chosen, rest%len(events))
			names = append(names, events[rest%len(events)].name)
		}
		t.Run(strings.Join(names, ", "), func(t *testing.T) {
			svc, _ := anOwnedService(t)
			r := &run{svc: svc, dir: filepath.Join(svc.DataDir, "exports"), held: map[string][]string{}}
			aKeysetIsMade(t, svc, "EOne")
			aKeysetIsMade(t, svc, "ETwo")
			write(t, r, next(r))
			for _, i := range chosen {
				events[i].do(t, r)
				write(t, r, next(r))
			}
			write(t, r, next(r))
			write(t, r, next(r))
		})
	}
}

// Keysets that fail one after another keep one copy for each time, not one for
// each copy made, and once a copy lacks nothing the device has two again.
func TestCopiesKeptForTheirMessagingKeysDoNotPileUp(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aKeysetIsMade(t, svc, "ETwo")
	aCopyIsWritten(t, svc, "b.iab")
	aCopyIsWritten(t, svc, "c.iab")
	theCopiesThereAre(t, dir, "b.iab", "c.iab")
	files, _ := keysetfiles.SealedFiles(svc.DataDir)
	good, err := os.ReadFile(filepath.Join(svc.DataDir, files[0]))
	if err != nil {
		t.Fatal(err)
	}
	oneKeysetOpensNoMore(t, svc)
	for i, name := range []string{"d.iab", "e.iab", "f.iab", "g.iab"} {
		aKeysetIsMade(t, svc, fmt.Sprintf("EMore%d", i))
		aCopyIsWritten(t, svc, name)
	}
	theCopiesThereAre(t, dir, "c.iab", "f.iab", "g.iab")
	if err := os.WriteFile(filepath.Join(svc.DataDir, files[0]), good, 0o600); err != nil {
		t.Fatal(err)
	}
	aCopyIsWritten(t, svc, "h.iab")
	theCopiesThereAre(t, dir, "g.iab", "h.iab")
}

// The device stops between any two steps of making a copy that lacks the keys.
func TestAStopWhileACopyIsMadeLosesNoMessagingKeys(t *testing.T) {
	for _, after := range []string{"it is listed", "it is noted", "what it lacks is recorded", "it is in its place"} {
		t.Run(after, func(t *testing.T) {
			svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
			aThinCopyIsThere(t, svc, dir, "b.iab")
			aThinCopyIsThere(t, svc, dir, "c.iab")
			theListOfCopiesIs(t, dir, "a.iab", "b.iab", "c.iab")
			theMessagingKeysOpenNoMore(t, svc)
			if err := ListAnExportToCome(dir, "d.iab"); err != nil {
				t.Fatal(err)
			}
			steps := []func(){
				func() { svc.noteThatMessagingKeysAreLacking() },
				func() {
					made := &ExportResult{Manifest: Manifest{CiphertextDigestQB64: "d"}, messagingKeysLeftOut: []string{"own"}}
					if err := svc.mayTakeItsPlace(made, filepath.Join(dir, "d.iab")); err != nil {
						t.Fatal(err)
					}
				},
				func() { aThinCopyIsThere(t, svc, dir, "d.iab") },
			}
			for _, step := range steps[:slices.Index([]string{"it is listed", "it is noted", "what it lacks is recorded", "it is in its place"}, after)] {
				step()
			}
			for _, name := range []string{"e.iab", "f.iab", "g.iab"} {
				aCopyIsWritten(t, svc, name)
			}
			theCopiesThereAre(t, dir, "a.iab", "f.iab", "g.iab")
		})
	}
}

// A copy asked for under the name of the one with the keys is refused, and that
// one stays as it is. What says which copy lacks what is in no backup.
func TestTheCopyWithTheMessagingKeysIsNotReplacedByName(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aCopyIsWritten(t, svc, "a.iab") // with every key: replaced as before
	theMessagingKeysOpenNoMore(t, svc)
	before, _ := os.ReadFile(filepath.Join(dir, "a.iab"))
	if _, err := svc.WriteACopyOnThisDevice("", "", "", "a.iab", nil); !errors.Is(err, ErrTheNameIsOfACopyThatIsKept) {
		t.Fatalf("it ended with %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "a.iab")); string(after) != string(before) {
		t.Error("the copy that is kept was replaced")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*"+archiveBeingWritten)); len(left) != 0 {
		t.Errorf("the refused copy was left behind: %v", left)
	}
	if skipReason(filepath.Join("exports", whatEachCopyLacks)) == "" {
		t.Error("a backup carries what the copies here lack")
	}
}

// Whether a copy may be replaced is decided before it is replaced. Another run
// that removes older copies between the two leaves one with the messaging keys.
func TestARunBetweenTheCheckAndTheReplacementLosesNoMessagingKeys(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	same, err := os.ReadFile(filepath.Join(dir, "a.iab"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.iab"), same, 0o600); err != nil {
		t.Fatal(err)
	}
	aThinCopyIsThere(t, svc, dir, "c.iab")
	theListOfCopiesIs(t, dir, "a.iab", "b.iab", "c.iab")
	theMessagingKeysOpenNoMore(t, svc)

	made := &ExportResult{Manifest: Manifest{CiphertextDigestQB64: "d"}, messagingKeysLeftOut: []string{"own"}}
	refused := svc.mayTakeItsPlace(made, filepath.Join(dir, "b.iab"))
	if removed, err := KeepNoMoreExportsThanAreKept(dir); err != nil || !slices.Equal(removed, []string{"a.iab"}) {
		t.Fatalf("the other run removed %v: %v", removed, err)
	}
	if refused == nil {
		aThinCopyIsThere(t, svc, dir, "b.iab")
	}
	if !holdsTheMessagingKeys(filepath.Join(dir, "b.iab")) {
		t.Fatal("no copy on the device holds the messaging keys any more")
	}
	if !errors.Is(refused, ErrTheNameIsOfACopyThatIsKept) {
		t.Fatalf("the replacement ended with %v", refused)
	}
}

// What one copy is known to hold of another, case by case. What is not known
// never counts for a copy.
func TestWhatOneCopyIsKnownToHoldOfAnother(t *testing.T) {
	copyOf := func(keys string, made int, lacks ...string) aCopyHere {
		return aCopyHere{keys, whatACopyLacks{Made: made, Lacks: lacks}}
	}
	notKnown := aCopyHere{"k9", whatACopyLacks{Made: 5, NotKnown: true}}
	for _, c := range []struct {
		name     string
		c, other aCopyHere
		holds    bool
	}{
		{"the same keys, neither recorded", copyOf("k1", 0), copyOf("k1", 0), true},
		{"later, and lacks nothing", copyOf("k2", 2), copyOf("k1", 1), true},
		{"later, and lacks what the other lacked", copyOf("k2", 2, "a"), copyOf("k1", 1, "a", "b"), true},
		{"later, and lacks one more", copyOf("k2", 2, "a", "b"), copyOf("k1", 1, "a"), false},
		{"made before", copyOf("k1", 1), copyOf("k2", 2), false},
		{"later, and holds no messaging keys", copyOf("", 2), copyOf("k1", 1), false},
		{"both lack one that could not be read", copyOf("k2", 2, ""), copyOf("k1", 1, ""), false},
		{"the other has no record", copyOf("k2", 2), copyOf("k1", 0), false},
		{"it has no record", copyOf("k2", 0), copyOf("k1", 1), false},
		{"it was found without a record", notKnown, copyOf("k1", 1), false},
		{"the other was found without a record, and it lacks nothing", copyOf("k2", 6), notKnown, true},
		{"the other was found without a record, and it lacks one", copyOf("k2", 6, "a"), notKnown, false},
	} {
		if got := c.c.holdsWhatIsIn(c.other); got != c.holds {
			t.Errorf("%s: %v, want %v", c.name, got, c.holds)
		}
	}
}

// Keysets whose files are emptied one after another are not taken for one.
func TestTwoEmptiedKeysetsAreTwo(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	aKeysetIsMade(t, svc, "ETwo")
	aKeysetIsMade(t, svc, "EThree")
	oneKeysetOpensNoMore(t, svc)
	aCopyIsWritten(t, svc, "b.iab")
	oneKeysetOpensNoMore(t, svc)
	for _, name := range []string{"c.iab", "d.iab", "e.iab"} {
		aCopyIsWritten(t, svc, name)
	}
	if !holdsTheMessagingKeys(filepath.Join(dir, "b.iab")) {
		t.Fatal("the only copy with the keyset that failed second is gone")
	}
}

// Where capitals do not tell two files apart, the kept copy is not replaced under
// its name in capitals, and a copy that may be replaced so is one copy after it.
func TestACopysNameInCapitalsIsTheSameCopy(t *testing.T) {
	svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
	if _, err := os.Stat(filepath.Join(dir, "A.iab")); err != nil {
		t.Skip("this file system tells A.iab from a.iab")
	}
	aCopyIsWritten(t, svc, "b.iab")
	aCopyIsWritten(t, svc, "A.iab")
	theCopiesThereAre(t, dir, "a.iab", "b.iab")
	if newest := newestExportName(dir); newest != "a.iab" {
		t.Errorf("the newest copy is %q", newest)
	}
	// As an earlier version listed them, the one file twice.
	theListOfCopiesIs(t, dir, "a.iab", "b.iab", "A.iab")
	if err := KeepTheNewestExports(dir, "A.iab"); err != nil {
		t.Fatal(err)
	}
	theCopiesThereAre(t, dir, "a.iab", "b.iab")

	if err := os.Remove(filepath.Join(dir, "b.iab")); err != nil {
		t.Fatal(err)
	}
	theMessagingKeysOpenNoMore(t, svc)
	made := &ExportResult{Manifest: Manifest{CiphertextDigestQB64: "d"}, messagingKeysLeftOut: []string{"own"}}
	for _, name := range []string{"a.iab", "A.iab"} {
		if _, err := svc.WriteACopyOnThisDevice("", "", "", name, nil); !errors.Is(err, ErrTheNameIsOfACopyThatIsKept) {
			t.Errorf("%s ended with %v", name, err)
		}
		if err := svc.mayTakeItsPlace(made, filepath.Join(dir, name)); !errors.Is(err, ErrTheNameIsOfACopyThatIsKept) {
			t.Errorf("%s may be replaced: %v", name, err)
		}
	}
	if !holdsTheMessagingKeys(filepath.Join(dir, "a.iab")) {
		t.Fatal("the kept copy was replaced")
	}
}

// An archive whose header does not say what it holds stays.
func TestACopyWhoseHeaderIsNotReadStays(t *testing.T) {
	encoded := func(m Manifest) []byte {
		raw, err := EncodeArchive(&ArchiveFile{Manifest: m})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for what, raw := range map[string][]byte{
		"a later format":     encoded(Manifest{FormatVersion: FormatVersion + 1, Sections: []SectionMeta{{Name: "x"}}}),
		"no sections":        encoded(Manifest{FormatVersion: FormatVersion}),
		"a header cut short": encoded(Manifest{FormatVersion: FormatVersion})[:20],
	} {
		t.Run(what, func(t *testing.T) {
			svc, dir := aDeviceWithACopyOfItsMessagingKeys(t)
			if err := os.WriteFile(filepath.Join(dir, "b.iab"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			theListOfCopiesIs(t, dir, "b.iab", "a.iab")
			for _, name := range []string{"c.iab", "d.iab"} {
				aCopyIsWritten(t, svc, name)
			}
			theCopiesThereAre(t, dir, "b.iab", "c.iab", "d.iab")
		})
	}
}
