package secureenclave_test

import (
	"encoding/json"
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
