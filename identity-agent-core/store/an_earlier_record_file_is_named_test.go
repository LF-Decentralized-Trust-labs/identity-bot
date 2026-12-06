package store

import (
	"os"
	"path/filepath"
	"testing"
)

// A record file made at an index of the earlier tree is named, by the one
// check start and a backup's files both use; a current one, or one of a key
// scheme this build does not know, is not.
func TestARecordFileFromBeforeThisKeyDesignIsNamed(t *testing.T) {
	for _, c := range []struct {
		rel, body string
		named     bool
	}{
		{LogSignerFile, `{"aid":"E","index":1}`, true},
		{LogSignerFile, `{"aid":"E","scheme":1}`, false},
		{LogSignerFile, `{"aid":"E","scheme":2}`, false},
		{WitnessingKeyFile, `{"aid":"B","index":1}`, true},
		{PrivateRelayEnrolmentFile, `{"aid":"E","index":1}`, true},
		{PublicRelayEnrolmentFile, `{"aid":"E","scheme":1}`, false},
		{AssetsFile, `{"a1":{"signing_index":4},"a2":{"key_scheme":1},"a3":{}}`, true},
		{AssetsFile, `{"a2":{"key_scheme":1},"a3":{"public_key":"D"}}`, false},
		{"some_store.db", `{"aid":"E"}`, false},
		{"Invocation_Signer.json", `{"aid":"E","index":1}`, true},
		{LogSignerFile, `not json`, false},
	} {
		if got := EarlierSchemeFile(c.rel, []byte(c.body)) != ""; got != c.named {
			t.Errorf("%s %s: named %v, want %v", c.rel, c.body, got, c.named)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, AssetsFile), []byte(`{"a1":{"signing_index":4}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := EarlierSchemeFiles(dir); len(got) != 1 || got[0] != "assets whose key was made at an index (1)" {
		t.Fatalf("the data directory's earlier asset was named %v", got)
	}
}
