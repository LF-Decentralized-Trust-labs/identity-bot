package backup

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"

	"identity-agent-core/atomicfile"
	"identity-agent-core/keysetfiles"
)

// THE LAST COPY WITH THE MESSAGING KEYS IS KEPT.
//
// A backup goes on where this device no longer opens its messaging keys (the key
// they are sealed under is damaged, or the hardware was replaced): everything
// else must still be backed up. But such a backup lacks them, and two of them
// would push out the copies on this device that hold them. The rule:
//
//	A copy may go only if every messaging keyset it holds, or could hold
//	because nothing says otherwise, is held for certain by a copy that stays.
//	One that is replaced: by the copy that comes in its place.
//
// mayGo is that rule, and the one place it is decided. Every removal goes
// through removeTheOlder and every replacement through mayTakeItsPlace, and both
// ask it. It looks at the copies there are, never at what was decided before, so
// it does not depend on the order things failed in, on a mark that was written,
// or on a copy's name. What is not known counts against removing:
//
//   - An archive whose header does not read, or is of a later format, stays.
//   - Two things alone show that one copy holds what another holds. Both headers
//     name the same messaging keys by digest; or both have a record
//     (whatEachCopyLacks), the one holds messaging keys, was made later, and
//     lacked no keyset but those the other lacked too.
//   - A copy without a record holds by the first alone, and is held by the second
//     only where the later copy lacks nothing. That is so where the record is
//     missing, damaged, out of date or could not be written.
//   - A keyset that could not be read is lacked by no other copy too.
//   - Two names of one file are one copy.
//
// So a device whose keys fail one after another keeps one copy for each time some
// failed, and lets them go once a copy that lacks nothing stands. A keyset whose
// own file is gone from the device is not noticed: a copy made then lacks nothing.

// keptForItsKeys is there, in the exports folder, from the first archive that
// lacks messaging keys until a copy that lacks none stands here: status speaks by
// it. The copy it names, or no name, is for an earlier version run after this one,
// which keeps that copy. Nothing here is removed or kept by it.
const keptForItsKeys = ".kept-for-its-messaging-keys.json"

func keptForItsMessagingKeys(dir string) string {
	raw, err := os.ReadFile(filepath.Join(dir, keptForItsKeys))
	if err != nil {
		return ""
	}
	var name string
	if json.Unmarshal(raw, &name) != nil || name != "" && AcceptableExportName(name) != nil {
		return ""
	}
	return name
}

// letTheCopyThatHeldTheMessagingKeysGo is called when an archive with every
// messaging key was made. copyStands is that it is a copy on this device, and in
// its place. Until one is, a copy that is kept stays.
func (s *Service) letTheCopyThatHeldTheMessagingKeysGo(copyStands bool) {
	dir := filepath.Join(s.DataDir, "exports")
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	if !copyStands && keptForItsMessagingKeys(dir) != "" {
		return
	}
	if err := os.Remove(filepath.Join(dir, keptForItsKeys)); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("[backup] the copy kept for its messaging keys could not be let go: %v", err)
	}
}

// noteThatMessagingKeysAreLacking is called when an archive that lacks messaging
// keys was made, before any copy is put in its place or removed for it.
func (s *Service) noteThatMessagingKeysAreLacking() {
	dir := filepath.Join(s.DataDir, "exports")
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	path := filepath.Join(dir, keptForItsKeys)
	if _, err := os.Stat(path); err == nil {
		return
	}
	raw, _ := json.Marshal(theNewestWithTheMessagingKeys(dir, readTheListOfExports(dir)))
	err := os.MkdirAll(dir, 0o700)
	if err == nil {
		err = atomicfile.Write(path, raw, 0o600)
	}
	if err != nil {
		log.Printf("[backup] it could not be noted that backups lack messaging keys: %v", err)
	}
}

func messagingKeysWarning(dataDir string) string {
	if _, err := os.Stat(filepath.Join(dataDir, "exports", keptForItsKeys)); err != nil {
		return ""
	}
	return "This device cannot open some of its private messaging keys, so new backups do not hold them. " +
		"Restore a backup made before, and keep it until then."
}

// theNewestWithTheMessagingKeys is the last of names, oldest first, that is a
// whole archive in dir which holds the messaging keys, or empty.
func theNewestWithTheMessagingKeys(dir string, names []string) string {
	for _, n := range slices.Backward(names) {
		path := filepath.Join(dir, n)
		if AcceptableExportName(n) == nil && holdsTheMessagingKeys(path) && readsBackWhole(path) {
			return n
		}
	}
	return ""
}

// holdsTheMessagingKeys is whether the archive at path holds messaging keys.
func holdsTheMessagingKeys(path string) bool {
	arch, err := (&archiveOnDisk{path: path}).header()
	return err == nil && theMessagingKeysIn(arch.Manifest) != ""
}

// theMessagingKeysIn is the digest of the messaging keys a header names among its
// sections, or empty. The note that stands in their place, where an earlier
// version carried the file as it was, is not them.
func theMessagingKeysIn(m Manifest) string {
	for _, s := range m.Sections {
		if s.Name == FileSectionPrefix+keysetfiles.TogetherFile && !keysetfiles.IsTheNotesDigest(s.DigestBlake3QB64) {
			return s.DigestBlake3QB64
		}
	}
	return ""
}

// whatEachCopyLacks records, for each copy here, which was made after which, and
// the messaging keysets it lacks. It names a copy by the digest of its body, so it
// is written before the copy is in its place, and never speaks of another copy
// that had the same name. A copy with no record, made by an earlier version or
// when the record could not be written, is given one when the next copy is made
// (NotKnown). It is not carried in a backup.
const whatEachCopyLacks = ".what-each-copy-lacks.json"

type whatACopyLacks struct {
	// Made is higher for a copy made later. It is counted, not timed: a clock
	// can be put back.
	Made int `json:"made"`
	// Lacks is the Collector's MessagingKeysLeftOut.
	Lacks []string `json:"lacks,omitempty"`
	// NotKnown is that the copy was found without a record: what it lacks is not
	// known, and Made says only that it is older than the copies above it.
	NotKnown bool `json:"not_known,omitempty"`
}

func readWhatEachCopyLacks(dir string) map[string]whatACopyLacks {
	var known map[string]whatACopyLacks
	if raw, err := os.ReadFile(filepath.Join(dir, whatEachCopyLacks)); err != nil || json.Unmarshal(raw, &known) != nil || known == nil {
		return map[string]whatACopyLacks{}
	}
	return known
}

// aCopyHere is what mayGo compares.
type aCopyHere struct {
	keys string // theMessagingKeysIn
	whatACopyLacks
}

func theCopyAt(path string, known map[string]whatACopyLacks) (aCopyHere, error) {
	arch, err := (&archiveOnDisk{path: path}).header()
	if err != nil {
		return aCopyHere{}, err
	}
	if arch.Manifest.FormatVersion > FormatVersion || len(arch.Manifest.Sections) == 0 {
		return aCopyHere{}, errors.New("the header does not say what the archive holds")
	}
	return aCopyHere{theMessagingKeysIn(arch.Manifest), known[arch.Manifest.CiphertextDigestQB64]}, nil
}

// holdsWhatIsIn is whether c is known to hold every messaging key other holds.
func (c aCopyHere) holdsWhatIsIn(other aCopyHere) bool {
	if c.keys == other.keys {
		return true
	}
	return c.keys != "" && !c.NotKnown && other.Made > 0 && c.Made > other.Made &&
		!slices.ContainsFunc(c.Lacks, func(keyset string) bool { return keyset == "" || !slices.Contains(other.Lacks, keyset) })
}

// isNoArchive is whether the file at path was read and does not begin as an
// archive does, as one that was left empty. It holds nothing.
func isNoArchive(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	begins := make([]byte, len(IABMagic))
	_, err = io.ReadFull(f, begins)
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || err == nil && string(begins) != IABMagic
}

// mayGo is whether the copy name in dir may be removed or replaced: it holds no
// messaging keys, or one of the others, or the copy that comes in its place, is
// known to hold them. One of the others counts only if it is another file, which
// reads back whole. known is what is recorded of each.
func mayGo(dir, name string, others []string, instead *aCopyHere, known map[string]whatACopyLacks) bool {
	file, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return errors.Is(err, fs.ErrNotExist)
	}
	c, err := theCopyAt(filepath.Join(dir, name), known)
	if err != nil {
		return isNoArchive(filepath.Join(dir, name))
	}
	if c.keys == "" || instead != nil && instead.holdsWhatIsIn(c) {
		return true // nothing is lost with it
	}
	return slices.ContainsFunc(others, func(n string) bool {
		if n == name || AcceptableExportName(n) != nil {
			return false
		}
		path := filepath.Join(dir, n)
		if at, err := os.Stat(path); err != nil || os.SameFile(file, at) {
			return false
		}
		other, err := theCopyAt(path, known)
		return err == nil && other.holdsWhatIsIn(c) && readsBackWhole(path)
	})
}

// oneNameForEachFile is names without each that is another name of a file a later
// one names, as where capitals do not tell two files apart.
func oneNameForEachFile(dir string, names []string) []string {
	var files []fs.FileInfo
	var out []string
	for _, n := range slices.Backward(names) {
		at, err := os.Stat(filepath.Join(dir, n))
		if err == nil && slices.ContainsFunc(files, func(f fs.FileInfo) bool { return os.SameFile(f, at) }) {
			continue
		}
		if err == nil {
			files = append(files, at)
		}
		out = append(out, n)
	}
	slices.Reverse(out)
	return out
}

// removeTheOlder removes the first older of the copies there, which are named
// oldest first, except each that may not go. stay is what is left, in order: one
// that could not be removed is in it, to be tried again.
func removeTheOlder(dir string, there []string, older int) (stay, removed []string, firstErr error) {
	stay = slices.Clone(there)
	known := readWhatEachCopyLacks(dir)
	for _, n := range there[:max(older, 0)] {
		if !mayGo(dir, n, stay, nil, known) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		removed = append(removed, n)
		stay = slices.DeleteFunc(stay, func(s string) bool { return s == n })
	}
	return stay, removed, firstErr
}

// ErrTheNameIsOfACopyThatIsKept is that a copy was asked for under the name of one
// that may not go.
var ErrTheNameIsOfACopyThatIsKept = errors.New("the copy of this name may hold messaging keys the new one lacks: choose another name")

// mayTakeItsPlace is asked before made is put at dest. For a copy on this device
// it records what made lacks, and refuses where dest is a copy that may not go.
func (s *Service) mayTakeItsPlace(made *ExportResult, dest string) error {
	dir, name := filepath.Join(s.DataDir, "exports"), filepath.Base(dest)
	if filepath.Dir(dest) != dir {
		return nil
	}
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	instead := aCopyHere{keys: theMessagingKeysIn(made.Manifest)}
	digest := made.Manifest.CiphertextDigestQB64
	here := readWhatEachCopyLacks(dir)
	if made.messagingKeysLeftOut != nil && digest != "" {
		known := here
		// A copy with no record was made before this one, and before or after any
		// other. So its number is above all of theirs and below this one's.
		found := whatACopyLacks{NotKnown: true}
		for _, lacks := range known {
			found.Made = max(found.Made, lacks.Made)
		}
		found.Made++
		here = map[string]whatACopyLacks{}
		copies, _ := os.ReadDir(dir)
		for _, at := range copies {
			if AcceptableExportName(at.Name()) != nil {
				continue
			}
			arch, err := (&archiveOnDisk{path: filepath.Join(dir, at.Name())}).header()
			if err != nil {
				continue
			}
			// One from before headers named a digest is never told from another.
			d := arch.Manifest.CiphertextDigestQB64
			if lacks, ok := known[d]; ok && d != "" {
				here[d] = lacks
			} else {
				here[d] = found
			}
		}
		instead.Made = found.Made + 1
		instead.Lacks = made.messagingKeysLeftOut
		here[digest] = instead.whatACopyLacks
		raw, err := json.Marshal(here)
		if err == nil {
			err = atomicfile.Write(filepath.Join(dir, whatEachCopyLacks), raw, 0o600)
		}
		if err != nil {
			log.Printf("[backup] what the copy lacks could not be recorded, so it counts for no other: %v", err)
		}
	}
	// By what is known now, also where it could not be written. Only by made: the
	// copy at dest is replaced after the lock is let go, and another run may have
	// removed any other copy by then, because the one at dest holds the same.
	if !mayGo(dir, name, nil, &instead, here) {
		return ErrTheNameIsOfACopyThatIsKept
	}
	return nil
}
