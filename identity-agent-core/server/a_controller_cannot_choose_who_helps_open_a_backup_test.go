package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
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
	router.ServeHTTP(w, asThatMachineTo(t, rentedMachineAID(s), aid, "PUT", "/api/backup/config", split, seed, "", time.Time{}))
	if w.Code != http.StatusConflict {
		t.Fatalf("a controller set who must help open a backup: %d %s", w.Code, w.Body)
	}
	cfg, _ := s.backupService().LoadConfig()
	if len(cfg.Split.Holders) != 0 || cfg.Split.Needed != 0 {
		t.Fatalf("the refused change was saved: %+v", cfg.Split)
	}

	w = httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachineTo(t, rentedMachineAID(s), aid, "PUT", "/api/backup/config",
		`{"recovery_preset":"seed_guardians_and"}`, seed, "", time.Time{}))
	if w.Code != http.StatusConflict {
		t.Fatalf("a controller set the recovery preset: %d %s", w.Code, w.Body)
	}

	w = httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachineTo(t, rentedMachineAID(s), aid, "PUT", "/api/backup/config",
		`{"wifi_only_tier23":true}`, seed, "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("a controller was refused a setting that opens nothing: %d %s", w.Code, w.Body)
	}
	if cfg, _ := s.backupService().LoadConfig(); !cfg.WifiOnlyTier23 {
		t.Fatal("the permitted change was not saved")
	}
}
