package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The backups this machine holds for somebody else are deleted by its owner. A controller is refused and every archive
// stays; the owner at their own device is served.
func TestAHeldBackupIsDeletedByTheOwner(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	const friend = "EKfriend000000000000000000000000000000000001"
	path := "/api/backup/held/" + friend
	archive := filepath.Join(s.DataDir, "backup_receive", friend, "20261226-120000.iab")
	if err := os.MkdirAll(filepath.Dir(archive), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archive, []byte("a friend's backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	target, err := s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, asThatMachineTo(t, target, w.ctlAID, http.MethodDelete, path, "", w.ctlSeed, "", time.Time{}))
	if rec.Code != http.StatusForbidden {
		t.Errorf("a controller deleting a held backup got %d %s, want 403", rec.Code, rec.Body)
	}
	if kept, err := os.ReadFile(archive); err != nil || string(kept) != "a friend's backup" {
		t.Fatalf("the held backup is not as it was: %q %v", kept, err)
	}

	// What is held stays the controller's to read.
	rec = httptest.NewRecorder()
	s.router.ServeHTTP(rec, asThatMachineTo(t, target, w.ctlAID, http.MethodGet, "/api/backup/held", "", w.ctlSeed, "", time.Time{}))
	if rec.Code != http.StatusOK {
		t.Errorf("a controller reading what is held got %d %s, want 200", rec.Code, rec.Body)
	}

	rec = httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(http.MethodDelete, path, ""))
	if rec.Code != http.StatusNoContent {
		t.Errorf("the owner deleting a held backup got %d %s, want 204", rec.Code, rec.Body)
	}
	if _, err := os.Stat(archive); !os.IsNotExist(err) {
		t.Errorf("the owner's deletion left the archive: %v", err)
	}
}
