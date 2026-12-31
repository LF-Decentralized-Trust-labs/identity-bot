package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/secureenclave/seedwraptest"
)

// A request that names fewer parts, as earlier front ends send, is taken and
// leaves no part out: not of the copy it asks for, nor of any made later.
func TestNoRequestLeavesAPartOutOfABackup(t *testing.T) {
	every := []string{"tier1", "tier2", "tier3"}
	dir := t.TempDir()
	seed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := seedwraptest.ThisMachinesOwnSeedIs(dir, seed); err != nil {
		t.Fatal(err)
	}
	s := exportServer(t, dir)
	const kept = "kept_by_an_add_on.json"
	if err := os.WriteFile(filepath.Join(dir, kept), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if w := putConfig(t, s, `{"default_tiers":["tier1"]}`); w.Code != http.StatusOK {
		t.Fatalf("the setting an earlier front end sends was refused: %d %s", w.Code, w.Body)
	}
	if cfg, err := s.backupService().LoadConfig(); err != nil || !slices.Equal(cfg.DefaultTiers, every) {
		t.Errorf("later backups would hold %v (%v)", cfg.DefaultTiers, err)
	}
	for name, body := range map[string]string{
		"asked.iab": `{"dest_path":"asked.iab","tiers":["tier1"]}`,
		"later.iab": `{"dest_path":"later.iab"}`,
	} {
		w := exportRequest(t, s, body)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
		var said struct {
			Tiers []string `json:"tiers"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &said); err != nil || !slices.Equal(said.Tiers, every) {
			t.Errorf("%s: the answer names %v (%v)", name, said.Tiers, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "exports", name))
		if err != nil {
			t.Fatal(err)
		}
		opened, _, err := backup.OpenArchive(raw, backup.OpenRequest{Mnemonic: sealTestMnemonic})
		if err != nil {
			t.Fatal(err)
		}
		if _, there := opened.Sections["file:"+kept]; !there {
			t.Errorf("%s does not hold the file an add-on keeps", name)
		}
	}
}
