package recovery

import (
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
// seed among them.
func (p *RestoredPayload) Wipe() {
	if p == nil || p.Bundle == nil {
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

// CheckItWouldRestore runs, against scratch, every check a restore makes
// before it writes anything: each section it reads is read, each path it
// would write resolves inside a data directory, and the archive's database is
// unpacked and brought to this build's schema. It writes nothing anywhere else,
// and removes scratch before it returns.
func CheckItWouldRestore(scratch string, payload *RestoredPayload) error {
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return fmt.Errorf("make the scratch place: %w", err)
	}
	defer os.RemoveAll(scratch)
	s := &Service{DataDir: scratch}
	checked, err := s.checkBeforeWriting(payload)
	if err != nil {
		return err
	}
	if checked.cleanup != nil {
		defer checked.cleanup()
	}
	if raw, ok := payload.Bundle.Sections["sqlite_identity_db"]; ok && len(raw) > 0 {
		path := filepath.Join(scratch, "identity.db")
		if err := unpackTheDatabase(path, raw); err != nil {
			return fmt.Errorf("unpack the backed-up database: %w", err)
		}
		if err := store.PrepareSnapshotForImport(path); err != nil {
			return err
		}
	}
	return nil
}
