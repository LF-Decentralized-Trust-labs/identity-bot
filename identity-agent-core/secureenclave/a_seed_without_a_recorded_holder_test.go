package secureenclave_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"os"
	"path/filepath"
	"testing"
)

// stripTheHolder rewrites the stored seed envelope without its holder, as an
// envelope written before the holder was recorded is.
func stripTheHolder(t *testing.T, dir string) {
	t.Helper()
	p := filepath.Join(dir, "secureenclave", "root_seed.key")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	delete(env, "holder")
	out, _ := json.Marshal(env)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A stored seed whose holder nothing records (an envelope and no origin file,
// as a build from before either was written left it) is not taken to be the
// machine's own: a restore does not replace it, and what it made is not
// dropped. A person's seed is never replaced on a guess.
func TestASeedNobodyRecordedTheHolderOfIsNotReplacedByARestore(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	dir := t.TempDir()
	held := bytes.Repeat([]byte{0x11}, 64)
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, held); err != nil {
		t.Fatal(err)
	}
	stripTheHolder(t, dir)
	if err := os.Remove(filepath.Join(dir, "secureenclave", "root_seed.origin")); err != nil {
		t.Fatal(err)
	}
	if secureenclave.ThisMachinesOwnSeedIsStored(dir) {
		t.Fatal("a seed with no recorded holder is taken to be the machine's own")
	}
	dropped := false
	_, err := secureenclave.ReplaceThisMachinesSeedWithARestoredOne(dir, bytes.Repeat([]byte{0x22}, 64),
		func() error { dropped = true; return nil })
	if !errors.Is(err, secureenclave.ErrADifferentSeedIsEstablished) || dropped {
		t.Fatalf("a seed with no recorded holder was replaced, or what it made dropped: %v, dropped %v", err, dropped)
	}
	if got, _ := secureenclave.LoadRootSeed(dir); !bytes.Equal(got, held) {
		t.Fatal("the stored seed changed")
	}
	// With only the origin file saying it is the machine's, as an envelope
	// from before holders were recorded has it, it is replaced.
	if err := secureenclave.RecordSeedOrigin(dir, secureenclave.SeedIsDeviceLocal); err != nil {
		t.Fatal(err)
	}
	if outcome, err := secureenclave.ReplaceThisMachinesSeedWithARestoredOne(dir, bytes.Repeat([]byte{0x22}, 64), nil); err != nil ||
		outcome != secureenclave.SeedReplaced {
		t.Fatalf("a machine's own seed, known by its origin record, was not replaced: %q %v", outcome, err)
	}
}
