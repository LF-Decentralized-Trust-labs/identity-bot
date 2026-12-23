package server

import (
	"testing"

	"identity-agent-core/store"
)

// A test's database left open keeps its memory, and its deleted files' space,
// until the last test of the package has ended.
func TestATestClosesTheDatabaseItOpened(t *testing.T) {
	var ds *store.SQLiteStore
	opened := t.Run("a test with a server", func(t *testing.T) {
		ds = newAuthTestServer(t).DataStore.(*store.SQLiteStore)
		if err := ds.DB().Ping(); err != nil {
			t.Fatal(err)
		}
	})
	if !opened {
		return
	}
	if err := ds.DB().Ping(); err == nil {
		t.Error("the database is still open after the test that opened it ended")
	}
}
