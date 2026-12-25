package recovery

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/store"
)

// A sign-in that has ended does not come back through a backup (ADR-072
// Amendment 18). The record of who is signed in is in no archive made now, and an
// archive from an earlier version, which carries it, does not write it. A record
// the device already had goes too: it can be older than the backup, and name a
// sign-in that has ended since. How long a sign-in lasts comes back with the
// asset. A restore that is abandoned puts the device's own record back.

const theAssetsKept = `{"a":{"id":"a","sign_in_lifetime_seconds":63072000}}`

func TestABackupDoesNotCarryWhoIsSignedIn(t *testing.T) {
	oldDir, oldStore, _ := anAgentWithRealDataInIt(t)
	for name, data := range map[string]string{store.BrowserKeySignInsFile: `{"signed":"in"}`, "kept_beside_it.json": theAssetsKept} {
		if err := os.WriteFile(filepath.Join(oldDir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c := &backup.Collector{DataDir: oldDir, Store: oldStore}
	bundle, _, err := c.Collect(backup.CollectOptions{Tiers: []string{backup.TierCritical, backup.TierImportant, backup.TierFull}})
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range bundle.Sections {
		if name == backup.FileSectionPrefix+store.BrowserKeySignInsFile || bytes.Contains(data, []byte(`{"signed":"in"}`)) {
			t.Errorf("the backup carries who is signed in, in %s", name)
		}
	}
	newDir, _ := restoreOntoAnotherDevice(t, oldDir, oldStore)
	if got, _ := os.ReadFile(filepath.Join(newDir, "kept_beside_it.json")); string(got) != theAssetsKept {
		t.Fatalf("an ordinary file did not come back: %q", got)
	}
	if _, err := os.Stat(filepath.Join(newDir, store.BrowserKeySignInsFile)); !os.IsNotExist(err) {
		t.Fatalf("somebody is signed in after the restore (%v)", err)
	}
}

func TestAnOlderBackupDoesNotWriteWhoWasSignedIn(t *testing.T) {
	older := buildTestArchiveWith(t, testMnemonic, nil, map[string][]byte{
		backup.FileSectionPrefix + store.BrowserKeySignInsFile: []byte(`{"was":"signed in"}`),
		backup.FileSectionPrefix + "kept_beside_it.json":       []byte(theAssetsKept),
	})
	for _, now := range []string{"", `{"is":"signed in now"}`} {
		dir := t.TempDir()
		file := filepath.Join(dir, store.BrowserKeySignInsFile)
		if now != "" {
			if err := os.WriteFile(file, []byte(now), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		payload, err := RestoreFromArchive(older, OpenRequest{Mnemonic: testMnemonic})
		if err != nil {
			t.Fatal(err)
		}
		if _, carried := payload.Bundle.Sections[backup.FileSectionPrefix+store.BrowserKeySignInsFile]; !carried {
			t.Fatal("this is about an archive that carries the record")
		}
		if err := aServiceOnAPersonsDevice(dir, nil, nil).applyPayload(payload); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "kept_beside_it.json")); string(got) != theAssetsKept {
			t.Fatalf("an ordinary file did not come back: %q", got)
		}
		if got, err := os.ReadFile(file); !os.IsNotExist(err) {
			t.Fatalf("the device had %q; after the restore somebody is signed in: %q (%v)", now, got, err)
		}
	}
}

func TestAnAbandonedRestorePutsBackWhoWasSignedIn(t *testing.T) {
	s := &Service{DataDir: t.TempDir()}
	file := filepath.Join(s.DataDir, store.BrowserKeySignInsFile)
	if err := os.WriteFile(file, []byte(`{"is":"signed in now"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.keepWhatTheImportReplaces("one", &checkedPayload{}); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := s.putBackTheFilesOf("one"); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(file); string(got) != `{"is":"signed in now"}` {
		t.Fatalf("the device's own record is %q (%v)", got, err)
	}
}

// The record goes before the first file is written and again after the last,
// each time while nothing reads or saves it; so a restore that stops among its
// files leaves nobody signed in either.
func TestWhoIsSignedInGoesBeforeAndAfterTheFiles(t *testing.T) {
	archive := buildTestArchiveWith(t, testMnemonic, nil, map[string][]byte{
		backup.FileSectionPrefix + "kept_beside_it.json": []byte(theAssetsKept),
	})
	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	record, beside := filepath.Join(dir, store.BrowserKeySignInsFile), filepath.Join(dir, "kept_beside_it.json")
	svc := aServiceOnAPersonsDevice(dir, nil, nil)
	var filesWritten []bool
	svc.WhileNoSignInIsSaved = func(do func() error) error {
		_, err := os.Stat(beside)
		filesWritten = append(filesWritten, err == nil)
		if err := os.WriteFile(record, []byte(`{"is":"signed in"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := do(); err != nil {
			return err
		}
		if _, err := os.Stat(record); !os.IsNotExist(err) {
			t.Errorf("the record is still there (%v)", err)
		}
		return nil
	}
	if err := svc.applyPayload(payload); err != nil {
		t.Fatal(err)
	}
	if len(filesWritten) != 2 || filesWritten[0] || !filesWritten[1] {
		t.Fatalf("the record was removed with the files written: %v, not before and after", filesWritten)
	}
}
