package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
)

// The export folder keeps the newest two archives the export route wrote.
//
// A person may ask for a backup every time they open a screen, the Identity
// Agent writes one itself whenever the one it has is behind or a day old, and
// each is a complete archive. Kept forever they would fill the disk. Only
// files the route itself wrote are ever removed, never anything else somebody
// put in the folder, so the route keeps a list of the names it wrote.
//
// Two, and not more: the newest, and the one before it in case the newest is
// the one that turns out wrong. Each further copy kept is the whole data
// directory again on the volume the data directory is on, and that volume is
// what a new copy needs room on (a_copy_needs_room_before_it_is_begun.go).
//
// An older copy is removed only after the new one is whole, checked and in
// its place: never to make room for one that is not. So where a new copy
// does not fit, the ones already kept stay, and status says there was no
// room.
//
// A device that holds more than two, from when more were kept, is brought to
// two before room is asked for, and there a copy counts only if its file
// reads back whole (readsBackWhole): what is removed is older than the
// newest two that do. A device that has not two such copies keeps every one
// it has.

// ExportsKept is how many archives the export route keeps.
const ExportsKept = 2

// exportLedger lists the names the export route wrote, oldest first. A leading
// dot, which no archive name may have, keeps it apart from them.
const exportLedger = ".written-by-export.json"

var exportLedgerMu sync.Mutex

// KeepTheNewestExports records that the export route wrote name in dir, then
// removes all but the newest ExportsKept archives it wrote there.
func KeepTheNewestExports(dir, name string) error {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()

	ledger := filepath.Join(dir, exportLedger)
	var written []string
	if raw, err := os.ReadFile(ledger); err == nil {
		// A ledger that does not parse is started again: forgetting old names
		// only keeps files, it never removes one the route did not write.
		_ = json.Unmarshal(raw, &written)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	// A name written again is the newest, not a second entry. A name with
	// no file is one that was listed before its copy was made
	// (ListAnExportToCome) and never was: it is no copy, and is not counted
	// as one.
	kept := written[:0]
	for _, n := range written {
		if n == name || AcceptableExportName(n) != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, n)); errors.Is(err, os.ErrNotExist) {
			continue
		}
		kept = append(kept, n)
	}
	kept = append(kept, name)

	var firstErr error
	// One kept for its messaging keys is beside those, not one of them.
	var beside []string
	if held := keptForItsMessagingKeys(dir); slices.Contains(kept, held) {
		beside = []string{held}
		kept = slices.DeleteFunc(kept, func(n string) bool { return n == held })
	}
	for len(kept) > ExportsKept {
		if err := os.Remove(filepath.Join(dir, kept[0])); err != nil &&
			!errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
		kept = kept[1:]
	}
	if err := writeTheListOfExports(ledger, append(beside, kept...)); err != nil {
		return err
	}
	return firstErr
}

// writeTheListOfExports writes the list whole or leaves the one there was: a
// list cut short would be read as no list, and every copy it named would
// stay for ever uncounted.
func writeTheListOfExports(ledger string, names []string) error {
	raw, err := json.Marshal(names)
	if err != nil {
		return err
	}
	return atomicfile.Write(ledger, raw, 0o600)
}

// ListAnExportToCome lists name in dir before its copy is made, so a copy
// that was put in its place and never recorded, because the device stopped
// between the two, is found again, counted and in time removed like any
// other. A name listed whose copy was never made has no file, and counts for
// nothing.
func ListAnExportToCome(dir, name string) error {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ledger := filepath.Join(dir, exportLedger)
	var written []string
	if raw, err := os.ReadFile(ledger); err == nil {
		_ = json.Unmarshal(raw, &written)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// A name that is listed and has its file is a copy that is kept: it
	// stays where it is in the list. Were it moved to the end here, a request
	// to write it again that was then refused would leave an older copy
	// counted as the newest.
	if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
		for _, n := range written {
			if n == name {
				return nil
			}
		}
	}
	listed := written[:0]
	for _, n := range written {
		if n != name {
			listed = append(listed, n)
		}
	}
	return writeTheListOfExports(ledger, append(listed, name))
}

// readsBackWhole is whether the file at path is an archive whose body is the
// one its header names: the header decodes, and the digest of the body as it
// stands is the digest in it. An archive from before headers named one is
// not known to be whole.
func readsBackWhole(path string) bool {
	on := &archiveOnDisk{path: path}
	arch, err := on.header()
	if err != nil || arch.Manifest.CiphertextDigestQB64 == "" {
		return false
	}
	digest, err := on.ciphertextDigest()
	return err == nil && digest == arch.Manifest.CiphertextDigestQB64
}

// KeepNoMoreExportsThanAreKept brings a folder that holds more archives the
// export route wrote than are kept to the newest ExportsKept that read back
// whole, and says which it removed. Only what is older than those is
// removed, so a folder that has not that many whole ones loses nothing, and
// one that is damaged and newer than them stays where it is. A folder with
// no list, or no more than are kept, is left as it is.
func KeepNoMoreExportsThanAreKept(dir string) (removed []string, err error) {
	removed, err = keepNoMoreExportsThanAreKept(dir)
	// What each held is forgotten with it, once the list is let go.
	for _, name := range removed {
		ForgetWhatAnExportHolds(dir, name)
	}
	return removed, err
}

func keepNoMoreExportsThanAreKept(dir string) (removed []string, err error) {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()

	ledger := filepath.Join(dir, exportLedger)
	raw, err := os.ReadFile(ledger)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var written []string
	if json.Unmarshal(raw, &written) != nil {
		return nil, nil
	}
	var there []string
	for _, n := range written {
		if AcceptableExportName(n) != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			there = append(there, n)
		}
	}
	held := keptForItsMessagingKeys(dir)
	if len(there) <= ExportsKept {
		return nil, nil
	}
	// From the newest back, to the ExportsKept-th that reads back whole.
	// Everything older than that one goes; with fewer whole ones, nothing.
	whole, oldestKept := 0, -1
	for i := len(there) - 1; i >= 0 && whole < ExportsKept; i-- {
		if readsBackWhole(filepath.Join(dir, there[i])) {
			whole++
			oldestKept = i
		}
	}
	if whole < ExportsKept || oldestKept <= 0 {
		return nil, nil
	}
	var firstErr error
	for _, n := range there[:oldestKept] {
		if n == held {
			continue
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed = append(removed, n)
	}
	stay := there[oldestKept:]
	// One that could not be removed is still listed, to be tried again.
	for _, n := range there[:oldestKept] {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			stay = append([]string{n}, stay...)
		}
	}
	if err := writeTheListOfExports(ledger, stay); err != nil {
		return removed, err
	}
	return removed, firstErr
}

// NewestExportAt is when the newest archive the export route wrote in dir, and
// that is still there, was written, or empty when there is none. Read from the
// route's own list, so a file somebody else put in the folder never counts.
func NewestExportAt(dir string) string {
	_, at := newestExport(dir)
	return at
}

// newestExportName is the name of the archive NewestExportAt speaks of, or
// empty when there is none.
func newestExportName(dir string) string {
	name, _ := newestExport(dir)
	return name
}

func newestExport(dir string) (name, at string) {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	raw, err := os.ReadFile(filepath.Join(dir, exportLedger))
	if err != nil {
		return "", ""
	}
	var written []string
	if json.Unmarshal(raw, &written) != nil {
		return "", ""
	}
	for i := len(written) - 1; i >= 0; i-- {
		if AcceptableExportName(written[i]) != nil {
			continue
		}
		if info, err := os.Stat(filepath.Join(dir, written[i])); err == nil {
			return written[i], info.ModTime().UTC().Format(time.RFC3339)
		}
	}
	return "", ""
}
