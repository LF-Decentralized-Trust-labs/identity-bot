package mobilecore

import (
	"database/sql"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/store"
)

// An app put back to an older version is given the sentence to show, and its
// core does not run.
func TestAPhonesCoreSaysThatItsDataIsNewer(t *testing.T) {
	dir := t.TempDir()
	s, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", filepath.Join(dir, "identity.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO identity_schema_migrations (version, description) VALUES (100000, 'newer')`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	err = StartServer(dir, port)
	if err == nil {
		StopServer()
		t.Fatal("the phone's core started on data from a newer version")
	}
	if IsRunning() || !strings.Contains(err.Error(), "data_from_a_newer_version") ||
		!strings.Contains(err.Error(), "Start the newer version again") {
		t.Fatalf("running %v, and the app is told: %v", IsRunning(), err)
	}
}
