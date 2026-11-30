package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"identity-agent-core/backup"
)

// Who must help open a backup is the owner's to decide. A controller that
// writes it through the backup configuration is refused and nothing changes;
// a setting that cannot open anything is still its to change.
func TestAControllerCannotChooseWhoHelpsOpenABackup(t *testing.T) {
	s := aRentedMachine(t, true, 11)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	router := s.buildRouter()

	const split = `{"split":{"needed":2,"holders":[` +
		`{"id":"Eone","kind":"device","public_key_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},` +
		`{"id":"Etwo","kind":"device","public_key_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}]}}`
	w := httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachine(t, aid, "PUT", "/api/backup/config", split, seed, "", time.Time{}))
	if w.Code != http.StatusConflict {
		t.Fatalf("a controller set who must help open a backup: %d %s", w.Code, w.Body)
	}
	cfg, _ := s.backupService().LoadConfig()
	if len(cfg.Split.Holders) != 0 || cfg.Split.Needed != 0 {
		t.Fatalf("the refused change was saved: %+v", cfg.Split)
	}

	w = httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachine(t, aid, "PUT", "/api/backup/config",
		`{"recovery_preset":"seed_guardians_and"}`, seed, "", time.Time{}))
	if w.Code != http.StatusConflict {
		t.Fatalf("a controller set the recovery preset: %d %s", w.Code, w.Body)
	}

	w = httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachine(t, aid, "PUT", "/api/backup/config",
		`{"wifi_only_tier23":true}`, seed, "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("a controller was refused a setting that opens nothing: %d %s", w.Code, w.Body)
	}
	if cfg, _ := s.backupService().LoadConfig(); !cfg.WifiOnlyTier23 {
		t.Fatal("the permitted change was not saved")
	}
}

// Where backups are sent is the owner's to decide. A controller cannot add,
// change or remove a destination by any route that can, and what the owner set
// is left as it was.
func TestAControllerCannotChooseWhereBackupsGo(t *testing.T) {
	s := aRentedMachine(t, true, 12)
	cfg, _ := s.backupService().LoadConfig()
	cfg.Destinations = []backup.Destination{{ID: "owners", Type: backup.DestLocalPath, Enabled: true, LocalPath: t.TempDir()}}
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	router := s.buildRouter()

	elsewhere := t.TempDir()
	attempts := []struct{ method, path, body string }{
		{"PUT", "/api/backup/config", `{"destinations":[{"id":"owners","type":"local_path","enabled":true,"local_path":"` + elsewhere + `"}]}`},
		{"PUT", "/api/backup/config", `{"destinations":[{"id":"owners","type":"local_path","enabled":false,"local_path":"` + cfg.Destinations[0].LocalPath + `"}]}`},
		{"PUT", "/api/backup/config", `{"destinations":[]}`},
		{"POST", "/api/backup/destinations", `{"destination":{"id":"mine","type":"local_path","enabled":true,"local_path":"` + elsewhere + `"}}`},
		{"DELETE", "/api/backup/destinations/owners", ""},
		{"POST", "/api/backup/google/start", `{}`},
		{"POST", "/api/backup/google/complete", `{}`},
	}
	for _, a := range attempts {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, asThatMachine(t, aid, a.method, a.path, a.body, seed, "", time.Time{}))
		if w.Code != http.StatusConflict && w.Code != http.StatusForbidden {
			t.Errorf("%s %s by a controller: %d %s", a.method, a.path, w.Code, w.Body)
		}
	}
	after, _ := s.backupService().LoadConfig()
	if len(after.Destinations) != 1 || after.Destinations[0].LocalPath != cfg.Destinations[0].LocalPath ||
		!after.Destinations[0].Enabled {
		t.Fatalf("where backups go was changed: %+v", after.Destinations)
	}
}
