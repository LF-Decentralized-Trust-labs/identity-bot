package secureenclave_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

func originIn(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "secureenclave", "root_seed.origin"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// That 24 words make the stored seed is recorded where the seed is a
// person's: recorded as a phrase's, or recorded nowhere, with an envelope
// that does not say it is the machine's own. A seed recorded as a machine's
// own keeps its record, and where no seed is stored nothing is written.
func TestThatTwentyFourWordsMakeTheSeedIsRecordedOnlyForAPersonsSeed(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	persons := bytes.Repeat([]byte{0x31}, 64)

	t.Run("recorded as a phrase's", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := secureenclave.StoreIdentityRootSeed(dir, persons); err != nil {
			t.Fatal(err)
		}
		if err := secureenclave.RecordSeedOrigin(dir, secureenclave.SeedFromPhrase); err != nil {
			t.Fatal(err)
		}
		if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dir); err != nil {
			t.Fatal(err)
		}
		if got := originIn(t, dir); got != secureenclave.SeedFromATwentyFourWordPhrase {
			t.Fatalf("the record is %q", got)
		}
	})

	t.Run("recorded nowhere", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := secureenclave.StoreIdentityRootSeed(dir, persons); err != nil {
			t.Fatal(err)
		}
		stripTheHolder(t, dir)
		if err := os.Remove(filepath.Join(dir, "secureenclave", "root_seed.origin")); err != nil {
			t.Fatal(err)
		}
		if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dir); err != nil {
			t.Fatal(err)
		}
		if got := originIn(t, dir); got != secureenclave.SeedFromATwentyFourWordPhrase {
			t.Fatalf("the record is %q", got)
		}
	})

	t.Run("a machine's own", func(t *testing.T) {
		dir := t.TempDir()
		if err := seedwraptest.ThisMachinesOwnSeedIs(dir, bytes.Repeat([]byte{0x32}, 64)); err != nil {
			t.Fatal(err)
		}
		stripTheHolder(t, dir)
		if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dir); err != nil {
			t.Fatal(err)
		}
		if got := originIn(t, dir); got != secureenclave.SeedIsDeviceLocal {
			t.Fatalf("a machine's own seed is recorded as %q", got)
		}
	})

	t.Run("a machine's own, its record not written", func(t *testing.T) {
		dir := t.TempDir()
		if err := seedwraptest.ThisMachinesOwnSeedIs(dir, bytes.Repeat([]byte{0x33}, 64)); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(dir, "secureenclave", "root_seed.origin")); err != nil {
			t.Fatal(err)
		}
		if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dir); err != nil {
			t.Fatal(err)
		}
		if got := originIn(t, dir); got != "" {
			t.Fatalf("a machine's own seed is recorded as %q", got)
		}
	})

	t.Run("no seed", func(t *testing.T) {
		dir := t.TempDir()
		if err := secureenclave.RecordThatTwentyFourWordsMakeTheSeed(dir); err != nil {
			t.Fatal(err)
		}
		if got := originIn(t, dir); got != "" {
			t.Fatalf("with no seed stored, the record says %q", got)
		}
	})
}
