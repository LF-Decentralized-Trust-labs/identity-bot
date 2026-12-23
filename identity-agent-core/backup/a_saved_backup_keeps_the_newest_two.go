package backup

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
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

	// A name written again is the newest, not a second entry.
	kept := written[:0]
	for _, n := range written {
		if n != name && AcceptableExportName(n) == nil {
			kept = append(kept, n)
		}
	}
	kept = append(kept, name)

	var firstErr error
	for len(kept) > ExportsKept {
		if err := os.Remove(filepath.Join(dir, kept[0])); err != nil &&
			!errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
		kept = kept[1:]
	}
	raw, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	// Plain write on purpose: a list of file names, not secret state.
	if err := os.WriteFile(ledger, raw, 0o600); err != nil {
		return err
	}
	return firstErr
}

// KeepNoMoreExportsThanAreKept removes, of the archives the export route
// wrote in dir and that are still there, all but the newest ExportsKept. The
// newest is never removed. A folder with no list, or no more than are kept,
// is left as it is.
func KeepNoMoreExportsThanAreKept(dir string) error {
	removed, err := keepNoMoreExportsThanAreKept(dir)
	// What each held is forgotten with it, once the list is let go.
	for _, name := range removed {
		ForgetWhatAnExportHolds(dir, name)
	}
	return err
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
	if len(there) <= ExportsKept {
		return nil, nil
	}
	var firstErr error
	for len(there) > ExportsKept {
		if err := os.Remove(filepath.Join(dir, there[0])); err != nil &&
			!errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
		removed = append(removed, there[0])
		there = there[1:]
	}
	out, err := json.Marshal(there)
	if err != nil {
		return removed, err
	}
	// Plain write on purpose: a list of file names, not secret state.
	if err := os.WriteFile(ledger, out, 0o600); err != nil {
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
