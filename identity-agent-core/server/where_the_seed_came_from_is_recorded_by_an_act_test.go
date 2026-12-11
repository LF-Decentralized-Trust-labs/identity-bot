package server

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
)

// The record of where a person's root seed came from is written only by the
// acts ADR-029 Amendment 10 lists: the handover, a restore opened with the 24
// words that make the seed, holding those words, and, at start, the words a
// device already holds. A restore never writes it back from an archive's
// files, whatever the archive calls the file.

func theRecordOfWhereTheSeedCameFrom(t *testing.T, s *CoreServer) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(s.DataDir, "secureenclave", "root_seed.origin"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func recordsWhereTheSeedCameFromAs(t *testing.T, s *CoreServer, origin string) {
	t.Helper()
	if err := secureenclave.RecordSeedOrigin(s.DataDir, origin); err != nil {
		t.Fatal(err)
	}
}

// anArchiveRewrittenFrom opens archive with the test words, has edit change
// its sections, and writes it again under the same words, signed by the
// identity of the device that made it (s) as every archive is.
func anArchiveRewrittenFrom(t *testing.T, s *CoreServer, archive []byte, edit func(map[string][]byte)) []byte {
	t.Helper()
	bundle, _, err := backup.OpenArchive(archive, backup.OpenRequest{Mnemonic: sealTestMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	edit(bundle.Sections)
	// An archive is written from the sections in order.
	bundle.Ordered = bundle.Ordered[:0]
	names := make([]string, 0, len(bundle.Sections))
	for name := range bundle.Sections {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: name, Data: bundle.Sections[name]})
	}
	made, err := (&backup.Collector{DataDir: t.TempDir(), Store: s.DataStore}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}},
		backup.ExportRequest{Mnemonic: sealTestMnemonic, Tiers: []string{backup.TierCritical}, Bundle: bundle,
			ArchiveSigner: s.archiveSigner()})
	if err != nil {
		t.Fatal(err)
	}
	return made.Bytes
}

const theRecordsSection = backup.FileSectionPrefix + "secureenclave/root_seed.origin"

// A restore in place from an archive that carries the record, by any
// spelling, leaves the device's own record as it was, and a backup does not
// carry it. "another-name" is a second name of the seed's folder.
func TestARestoreNeverWritesTheRecordOfWhereTheSeedCameFrom(t *testing.T) {
	for _, name := range []string{
		theRecordsSection,
		backup.FileSectionPrefix + "SecureEnclave/Root_Seed.ORIGIN",
		backup.FileSectionPrefix + "secureenclave/root_seed.origin.",
		backup.FileSectionPrefix + "secureenclave./root_seed.origin ",
		backup.FileSectionPrefix + "another-name/root_seed.origin",
	} {
		t.Run(name, func(t *testing.T) {
			phone, _ := aFoundedPhone(t)
			if strings.Contains(name, "another-name") {
				if runtime.GOOS == "windows" {
					t.Skip("a second name of a folder is made here with a symbolic link")
				}
				if err := os.Symlink(filepath.Join(phone.DataDir, "secureenclave"),
					filepath.Join(phone.DataDir, "another-name")); err != nil {
					t.Fatal(err)
				}
			}
			raw, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")
			// The archive says the seed is the device's own. The restore's own
			// act never takes a record that says so, so if the archive's copy
			// were written it would still be there afterwards.
			archive := anArchiveRewrittenFrom(t, phone, raw, func(sections map[string][]byte) {
				sections[name] = []byte(secureenclave.SeedIsDeviceLocal)
			})
			w := restoreThrough(t, phone, archive, sealTestMnemonic)
			if w.Code != http.StatusOK && !strings.Contains(w.Body.String(), "a restore does not write") {
				t.Fatalf("the restore failed for another reason: %d %s", w.Code, w.Body)
			}
			if got := theRecordOfWhereTheSeedCameFrom(t, phone); got != secureenclave.SeedFromATwentyFourWordPhrase {
				t.Fatalf("after a restore from an archive that names the record as %q, the record says %q", name, got)
			}
			again, _ := theCopyKeptOnTheDevice(t, phone, "kept-after.iab")
			bundle, _, err := backup.OpenArchive(again, backup.OpenRequest{Mnemonic: sealTestMnemonic})
			if err != nil {
				t.Fatal(err)
			}
			for section := range bundle.Sections {
				if strings.Contains(strings.ToLower(section), "root_seed.origin") {
					t.Fatalf("a backup carries the record of where the seed came from, as %q", section)
				}
			}
		})
	}
}

// A restore in place opened with the 24 words that make the stored seed
// records the seed as a 24-word phrase's by its own act, so a device an
// earlier version left recorded only as a phrase's backs up again.
func TestARestoreOpenedWithTheTwentyFourWordsRecordsTheSeedAsTheirs(t *testing.T) {
	phone, _ := aFoundedPhone(t)
	raw, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")
	archive := anArchiveRewrittenFrom(t, phone, raw, func(sections map[string][]byte) {
		delete(sections, theRecordsSection)
	})
	recordsWhereTheSeedCameFromAs(t, phone, secureenclave.SeedFromPhrase)
	notCalledBackedUp(t, phone, "recorded as an earlier version's")
	if w := restoreThrough(t, phone, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the restore in place: %d %s", w.Code, w.Body)
	}
	if got := theRecordOfWhereTheSeedCameFrom(t, phone); got != secureenclave.SeedFromATwentyFourWordPhrase {
		t.Fatalf("a restore opened with the 24 words left the record %q", got)
	}
	theCopyKeptOnTheDevice(t, phone, "kept-after.iab")
}
