package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
)

// doesNotOpen is hardware that works and does not open one thing.
type doesNotOpen struct {
	seedwraptest.Wrapper
	refused string
}

func (w doesNotOpen) Unwrap(b []byte) ([]byte, error) {
	if string(b) == w.refused {
		return nil, errors.New("another chip wrapped this")
	}
	return w.Wrapper.Unwrap(b)
}

// Where a change of the identity secret is refused, the owner is told to restore
// a backup only for the key a restore brings back, and which backup helps.
func TestARefusedChangeOfTheSecretSaysWhatHelps(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	const next = `{"new":"a long enough secret"}`
	refused := func(t *testing.T, h http.Handler) string {
		t.Helper()
		w := askTheLock(t, h, http.MethodPut, "/api/lock/secret", next, true)
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the identity secret was not changed") {
			t.Fatalf("answered %d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	t.Run("the key of the messaging keys", func(t *testing.T) {
		dir := t.TempDir()
		_, h := aGatedCore(t, dir)
		if err := (keysetfiles.Files{DataDir: dir}).Put(keysetfiles.Keyset{Name: "EOwn", Keys: []byte(`{"x_priv":"own"}`)}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, keysetfiles.DeviceKeyFile))
		if err != nil {
			t.Fatal(err)
		}
		var held struct{ Key string }
		if err := json.Unmarshal(raw, &held); err != nil {
			t.Fatal(err)
		}
		blob, err := base64.StdEncoding.DecodeString(held.Key)
		if err != nil || len(blob) == 0 {
			t.Fatalf("setup: %d bytes, %v", len(blob), err)
		}
		t.Cleanup(secureenclave.UseSeedWrapper(doesNotOpen{seedwraptest.Wrapper{Works: true}, string(blob)}))
		said := refused(t, h)
		for _, want := range []string{"messaging keys", "restore a backup made before it stopped opening", "later ones do not hold your messaging keys"} {
			if !strings.Contains(said, want) {
				t.Errorf("%q is not in %s", want, said)
			}
		}
	})

	t.Run("something else", func(t *testing.T) {
		dir := t.TempDir()
		_, h := aGatedCore(t, dir)
		if err := os.WriteFile(filepath.Join(dir, "secureenclave", "recovery_phrase.key"), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
		if said := refused(t, h); strings.Contains(said, "backup") || strings.Contains(said, "messaging") {
			t.Errorf("a damaged recovery phrase is answered as the messaging keys are: %s", said)
		}
	})
}
