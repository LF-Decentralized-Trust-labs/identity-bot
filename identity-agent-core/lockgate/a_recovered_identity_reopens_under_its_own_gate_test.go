package lockgate

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// aPhonesOwnKeys is a per-profile wrapper whose keys belong to one phone: what
// one phone wrapped opens on no other, even under a key of the same name, as a
// Secure Enclave, a Keystore or a TPM key does. Not security; it makes
// "wrapped on another phone" a failure a test can see.
type aPhonesOwnKeys struct{ phone, name string }

func (aPhonesOwnKeys) Available() bool { return true }
func (aPhonesOwnKeys) Scheme() string  { return "test-wrap-per-phone" }
func (w aPhonesOwnKeys) tag() []byte {
	sum := sha256.Sum256([]byte("a phone's key|" + w.phone + "|" + w.name))
	return sum[:8]
}
func (w aPhonesOwnKeys) Wrap(p []byte) ([]byte, error) {
	return append(xorA5(p), w.tag()...), nil
}
func (w aPhonesOwnKeys) Unwrap(b []byte) ([]byte, error) {
	if len(b) < 8 || !bytes.Equal(b[len(b)-8:], w.tag()) {
		return nil, errors.New("this was wrapped by another key")
	}
	return xorA5(b[:len(b)-8]), nil
}

func xorA5(p []byte) []byte {
	out := make([]byte, len(p))
	for i, b := range p {
		out[i] = b ^ 0xA5
	}
	return out
}
func (w aPhonesOwnKeys) KeyNameFor(profile string) string {
	return secureenclave.ProfileKeyName("test-phone-key", profile)
}
func (w aPhonesOwnKeys) ForKey(name string) secureenclave.SeedWrapper {
	return aPhonesOwnKeys{phone: w.phone, name: name}
}

// An identity recovered from a backup onto a phone that made its own gate for
// it reopens after a restart under that gate. The backup was made on another
// phone, whose gate key is held under that phone's hardware. Before the gate's
// folder was left out of backups and restores, the restore wrote the other
// phone's device-held key over this one's, and the next start could not open
// it: the identity stayed locked until it was recovered again.
func TestARecoveredIdentityReopensUnderTheGateItsPhoneMade(t *testing.T) {
	seedwraptest.ThisMachineHoldsAKeyPerProfile(t)
	t.Cleanup(Install())

	onPhone := func(phone string) {
		t.Cleanup(secureenclave.UseSeedWrapper(aPhonesOwnKeys{phone: phone}))
	}
	// Both phones keep each profile in a folder of the same name, as the
	// a front end may, so nothing but the hardware tells the two gates apart.
	const profile = "data"

	// Phone B holds the identity, gated and logged in, and backs it up.
	onPhone("B")
	dirB := t.TempDir()
	sb := NewSession(OpenProfile(dirB, profile), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dirB) })
	if err := sb.Found(); err != nil {
		t.Fatal(err)
	}
	sections := map[string][]byte{}
	if err := filepath.WalkDir(dirB, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dirB, path)
		if backup.NotRestored(rel) != "" {
			return nil // what a backup leaves out, it does not carry
		}
		raw, err := os.ReadFile(path)
		sections[backup.FileSectionPrefix+filepath.ToSlash(rel)] = raw
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Phone C makes a new profile to recover into: its own gate, logged in.
	onPhone("C")
	dirC := t.TempDir()
	sc := NewSession(OpenProfile(dirC, profile), &Gate{Mode: ModePhone})
	t.Cleanup(func() { drop(dirC) })
	if err := sc.Found(); err != nil {
		t.Fatal(err)
	}
	own, err := sc.Key()
	if err != nil {
		t.Fatal(err)
	}

	// The restore writes what the archive carries, and stores the seed by its
	// own act, under the gate phone C made.
	seed := bytes.Repeat([]byte{9}, 32)
	files, _, err := backup.FilesToRestore(sections)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := backup.RestoreFile(dirC, f.Rel, f.Raw); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := secureenclave.StoreIdentityRootSeed(dirC, seed); err != nil {
		t.Fatal(err)
	}

	// Phone C restarts: the core reopens the profile with nobody present.
	drop(dirC)
	again := NewSession(OpenProfile(dirC, profile), &Gate{Mode: ModePhone})
	if err := again.Reopen(); err != nil {
		t.Fatalf("the recovered identity stays locked after a restart: %v", err)
	}
	got, err := again.Key()
	if err != nil {
		t.Fatalf("the recovered identity is not open after a restart: %v", err)
	}
	if !bytes.Equal(got, own) {
		t.Fatal("the recovered identity reopened under another gate key than the one its phone made")
	}
	if back, err := secureenclave.LoadRootSeed(dirC); err != nil || !bytes.Equal(back, seed) {
		t.Fatalf("the recovered identity's seed does not open after a restart: %v", err)
	}
}

// The backup names the gate's folder itself, since it cannot import this
// package. Each file of the gate, by the names this package writes, is one the
// backup leaves out and a restore does not write.
func TestTheBackupNamesTheGatesFolderAsTheGateDoes(t *testing.T) {
	for _, f := range []string{recordFile, gateCopyFile, deviceHeldFile, attemptsFile, spentFile, changeJournalFile,
		deviceHeldFile + ".tmp-1"} {
		rel := filepath.Join(gateDirName, f)
		if backup.NotRestored(rel) == "" {
			t.Fatalf("a backup carries, and a restore writes, %s", rel)
		}
	}
}
