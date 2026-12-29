package recovery

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"identity-agent-core/backup"
	"identity-agent-core/store"
)

// OpenWithContentKey opens an archive with the content key an owner's device
// sent (ADR-029 Amendment 6), in memory, and reads what it restores. No
// recovery phrase is involved and none is accepted.
func OpenWithContentKey(arch *backup.ArchiveFile, key []byte) (*RestoredPayload, error) {
	bundle, err := backup.OpenArchiveWithContentKey(arch, key)
	if err != nil {
		return nil, err
	}
	if !arch.Manifest.SelfSufficient || arch.Manifest.SnapshotType != backup.SnapshotFull {
		return nil, fmt.Errorf("the archive is not a complete one")
	}
	out := &RestoredPayload{Manifest: arch.Manifest, Bundle: bundle}
	if err := out.readSections(); err != nil {
		return nil, err
	}
	return out, nil
}

// RootSeed is the root seed the archive carries, or nil.
func (p *RestoredPayload) RootSeed() []byte { return p.rootSeed() }

// Wipe overwrites what the payload holds in memory: every section, the root
// seed among them, and what the recovery words that opened it gave: their
// seed, which is the owner's root where an owner's words opened it, and the
// seal key and owner bytes it unwrapped.
func (p *RestoredPayload) Wipe() {
	if p == nil {
		return
	}
	clear(p.wordsSeed)
	clear(p.wordsSealKey)
	clear(p.wordsSealOwnerBytes)
	p.wordsSeed, p.wordsSealKey, p.wordsSealOwnerBytes = nil, nil, nil
	if p.Bundle == nil {
		return
	}
	for i := range p.Bundle.Ordered {
		clear(p.Bundle.Ordered[i].Data)
	}
	for k, v := range p.Bundle.Sections {
		clear(v)
		delete(p.Bundle.Sections, k)
	}
}

// CheckItWouldRestore runs every check a restore makes before it writes
// anything: each section it reads is read, and each path it would write
// resolves inside a data directory. Where scratch is given, a place on a
// sealed machine's encrypted volume, the archive's database is also unpacked
// there and brought to this build's schema, and scratch is removed before this
// returns. Where it is empty, nothing touches a disk: the database is checked
// to be one only as far as its header says (DatabaseCheckedInMemory), since
// migrating it needs a file.
func CheckItWouldRestore(scratch string, payload *RestoredPayload) error {
	dataDir := scratch
	if dataDir == "" {
		// Paths are only resolved against it; with no store nothing is written.
		dataDir = filepath.Join(string(filepath.Separator), "a-check-run-writes-nothing")
	} else {
		if err := os.MkdirAll(scratch, 0o700); err != nil {
			return fmt.Errorf("make the scratch place: %w", err)
		}
		defer os.RemoveAll(scratch)
	}
	s := &Service{DataDir: dataDir}
	checked, err := s.checkBeforeWriting(payload)
	if err != nil {
		return err
	}
	if checked.cleanup != nil {
		defer checked.cleanup()
	}
	if scratch != "" {
		if err := refuseANewerActivityLog(scratch, checked.files); err != nil {
			return err
		}
	}
	raw, ok := payload.Bundle.Sections["sqlite_identity_db"]
	if !ok || len(raw) == 0 {
		return nil
	}
	if scratch == "" {
		if !bytes.HasPrefix(raw, []byte("SQLite format 3\x00")) {
			return fmt.Errorf("the archive's database is not an SQLite database")
		}
		return nil
	}
	path := filepath.Join(scratch, "identity.db")
	if err := unpackTheDatabase(path, raw); err != nil {
		return fmt.Errorf("unpack the backed-up database: %w", err)
	}
	return saidToBeNewer(store.PrepareSnapshotForImport(path))
}
