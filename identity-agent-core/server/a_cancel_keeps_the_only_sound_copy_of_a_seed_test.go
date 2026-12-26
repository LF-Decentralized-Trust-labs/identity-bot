package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/secureenclave"
)

// withOneByteOfTheSealedSeedChanged is the root seed's file with one byte of what it
// seals changed, and nothing of what is written beside that.
func withOneByteOfTheSealedSeedChanged(t *testing.T, file []byte) []byte {
	t.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(file, &envelope); err != nil {
		t.Fatal(err)
	}
	text, _ := envelope["blob"].(string)
	blob, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(blob) == 0 {
		t.Fatalf("the file holds no sealed seed: %v", err)
	}
	blob[len(blob)-1] ^= 1
	envelope["blob"] = base64.StdEncoding.EncodeToString(blob)
	changed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	return changed
}

// A device had a root seed of its own, and stops while a recovery is put back, once
// that seed is back. The one in use is then damaged. The copy kept with the recovery
// is the only sound one here, so a cancel does not remove it, whatever the damaged file is
// read as: a start seals any bytes long enough as a seed from before the envelope.
func TestACancelKeepsTheOnlySoundCopyOfASeed(t *testing.T) {
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	r := &anImportedRecovery{rl: rl, front: frontOf(t, bob)}
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatal(w.Code)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")
	d := aStartedDevice(t, rl)
	if w := handsOver(t, d); w.Code != http.StatusCreated { // a root seed of its own, and no identity
		t.Fatal(w.Code)
	}
	its, err := secureenclave.LoadRootSeed(d.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	pointTheBootstrapPoolAt(t, bob.witnessKey, r.front.url)
	stopsBeforeItsRotation(d)
	if w := restoreThrough(t, d, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("finished")
	}
	r.id = theOnlySession(t, d).ID
	svc := d.recoveryService()
	var marked, written string
	hold, back := svc.HoldTheLists, svc.TheRestoreWasPutBack
	svc.HoldTheLists = func() func() {
		if marked == "" {
			marked = diskOf(t, d.DataDir)
		}
		return hold()
	}
	svc.TheRestoreWasPutBack = func(id string) { written = diskOf(t, d.DataDir); back(id) }
	if w := abandons(t, d, r.id, local); w.Code != http.StatusOK || marked == "" || written == "" {
		t.Fatalf("%d %s %q %q", w.Code, w.Body, marked, written)
	}
	seed := filepath.Join("secureenclave", "root_seed.key")
	sum := sha256.Sum256([]byte("files/" + filepath.ToSlash(seed)))
	aside := func(dir string) string { return filepath.Join(keptBy(t, dir), "back", hex.EncodeToString(sum[:])) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	justBack := diskOf(t, marked)
	copied := filepath.Join(keptBy(t, justBack), "files", seed)
	sound, err := os.ReadFile(copied)
	must(err)
	must(os.WriteFile(filepath.Join(justBack, seed), sound, 0o600))
	must(os.MkdirAll(filepath.Dir(aside(justBack)), 0o700))
	must(os.Rename(copied, aside(justBack)))

	other := bytes.Repeat([]byte("another seed"), 6)[:64]
	oneByte := withOneByteOfTheSealedSeedChanged(t, sound)
	for _, c := range []struct {
		name        string
		copy, inUse []byte
		itsOwn      bool
	}{
		{"a few bytes of text", sound, []byte("damaged"), false},
		{"empty", sound, nil, false},
		{"cut short", sound, sound[:len(sound)/2], false},
		{"zeros", sound, make([]byte, len(sound)), false},
		{"one byte changed", sound, oneByte, false},
		{"other bytes", sound, other, false},
		{"not damaged", sound, sound, true},
		{"not damaged and from before the envelope", its, its, true},
	} {
		for at, from := range map[string]string{"the seed is back": justBack, "all is back": written} {
			for _, databaseGone := range []bool{false, true} {
				if databaseGone && at == "all is back" {
					continue // it is set aside by then
				}
				name := c.name + ", " + at
				if databaseGone {
					name += ", the kept database is gone"
				}
				t.Run(name, func(t *testing.T) {
					dir := diskOf(t, from)
					must(os.WriteFile(aside(dir), c.copy, 0o600))
					must(os.WriteFile(filepath.Join(dir, seed), c.inUse, 0o600))
					if databaseGone {
						must(os.Remove(filepath.Join(keptBy(t, dir), "identity.db")))
					}
					s := r.startedOn(t, dir)
					if now, err := secureenclave.LoadRootSeed(dir); (err == nil && bytes.Equal(now, its)) != c.itsOwn {
						t.Fatalf("the seed in use is its own %t: %v", !c.itsOwn, err)
					}
					if c.itsOwn {
						if left := len(s.recoveryService().InProgress()); (left == 0) == databaseGone {
							t.Fatalf("recoveries left after the start: %d", left)
						}
						return
					}
					kept := func(when string) {
						t.Helper()
						if now, err := os.ReadFile(aside(dir)); err != nil || !bytes.Equal(now, c.copy) {
							t.Fatalf("%s the copy is not as it was: %v", when, err)
						}
					}
					kept("after the start")
					if w := asksFor(s, "/api/recovery/sessions/"+r.id+"/cancel", ""); w.Code != http.StatusBadRequest ||
						!strings.Contains(w.Body.String(), "the root seed") {
						t.Fatalf("the cancel was answered %d %s", w.Code, w.Body)
					}
					kept("after the cancel")
					if w := abandons(t, s, r.id, local); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "Cancel it") {
						t.Fatalf("the abandon was answered %d %s", w.Code, w.Body)
					}
					s.Stop()
					r.startedOn(t, dir)
					kept("after the second start")
				})
			}
		}
	}
}
