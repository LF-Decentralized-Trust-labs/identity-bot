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

// The same for a server New made and nobody started, which holds two
// databases, and for one New panicked over, which nobody is handed.
func TestATestClosesTheDatabasesOfAServerNewMade(t *testing.T) {
	var s *CoreServer
	made := t.Run("a test with a server New made", func(t *testing.T) { s = aFreshPersonsDevice(t) })
	if !made || s == nil {
		return
	}
	if err := s.DataStore.(*store.SQLiteStore).DB().Ping(); err == nil {
		t.Error("the identity's database is still open after the test that made the server ended")
	}
	if err := s.ActivityLog.DB().Ping(); err == nil {
		t.Error("the activity log's database is still open after the test that made the server ended")
	}

	unsealedAfter(t)
	onlyAddons(t, Addon{ID: "refused", Prefixes: []string{"/"}, Prepare: func(made *CoreServer) { s = made }})
	if _, refused := newPanics(t); !refused {
		t.Fatal("New did not panic, so this proves nothing")
	}
	if err := s.DataStore.(*store.SQLiteStore).DB().Ping(); err == nil {
		t.Error("the database of a server New panicked over is still open")
	}
}

// stopsForReal stops s as a running server is stopped: its work is ended and
// waited for, and then its databases are closed. Stop alone does nothing for a
// server New made and nobody started, so its work goes on and both databases
// stay open. Stopping a server that has stopped already does no harm.
func stopsForReal(s *CoreServer) {
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	s.Stop()
}
