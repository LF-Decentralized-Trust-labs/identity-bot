package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
)

// holdForOthers is the setting that is not about this device's own backups.
const holdForOthers = "hold backups for others"

// everyBackupSetting is each request that changes a backup setting, over a
// configuration that has backups on and one place, "kept".
var everyBackupSetting = map[string]struct{ method, path, body string }{
	"switch backup off":         {"PUT", "/api/backup/config", `{"enabled":false}`},
	"stop the daily backup":     {"PUT", "/api/backup/config", `{"schedule_daily":false}`},
	"add a place":               {"PUT", "/api/backup/config", `{"destinations":[{"id":"new","type":"paired_agent","paired_url":"https://chosen.example","enabled":true}]}`},
	"change the parts":          {"PUT", "/api/backup/config", `{"default_tiers":["tier1"]}`},
	"add a place by its route":  {"POST", "/api/backup/destinations", `{"destination":{"id":"new","type":"paired_agent","paired_url":"https://chosen.example","enabled":true}}`},
	"point a place elsewhere":   {"POST", "/api/backup/destinations", `{"destination":{"id":"kept","type":"paired_agent","paired_url":"https://chosen.example","enabled":true}}`},
	"remove a place":            {"DELETE", "/api/backup/destinations/kept", ""},
	"keep a store's sign-in":    {"POST", "/api/backup/credentials", `{"credentials":{}}`},
	"begin a Google sign-in":    {"POST", "/api/backup/google/start", `{"redirect_uri":"http://127.0.0.1:1/"}`},
	"complete a Google sign-in": {"POST", "/api/backup/google/complete", `{"state":"s","code":"c","redirect_uri":"http://127.0.0.1:1/"}`},
	holdForOthers:               {"PUT", "/api/backup/offer", `{"accepting":true,"accepting_new_identities":true}`},
}

// anIdentityAgentWithBackupsOn is an Identity Agent on a device of kind, with
// backups on, one place, and a paired computer that may act for its owner.
func anIdentityAgentWithBackupsOn(t *testing.T, kind devicekind.Kind) (s *CoreServer, router http.Handler, asTheComputer func(method, path, body string) *http.Request) {
	t.Helper()
	s = aRentedMachine(t, kind == devicekind.Machine, 11)
	s.kind = kind
	// A request that leaves backups on begins the daily backup, which writes
	// into the data directory: it ends before that directory is removed.
	daily := s.backupService().Scheduler
	t.Cleanup(func() { daily.Stop(); daily.Wait() })
	if err := s.backupService().ChangeConfig(func(cfg *backup.Config) error {
		cfg.Enabled = true
		cfg.Destinations = []backup.Destination{{ID: "kept", Type: backup.DestLocalPath, LocalPath: t.TempDir(), Enabled: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	return s, s.buildRouter(), func(method, path, body string) *http.Request {
		return asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), aid, method, path, body, seed, "", time.Time{})
	}
}

// On a person's own device the person there changes whether it is backed up and
// where to, and a paired computer changes none of that: it is refused as owner-only, and what
// is stored stays as it was.
func TestAPairedComputerChangesNoBackupSettingOnAPersonsDevice(t *testing.T) {
	for what, ask := range everyBackupSetting {
		if what == holdForOthers {
			continue // TestAPairedComputerStillSetsWhatAPersonsDeviceHoldsForOthers
		}
		t.Run(what, func(t *testing.T) {
			s, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.PersonsDevice)
			before, err := s.backupService().LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, asTheComputer(ask.method, ask.path, ask.body))
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"`+reasonOwnerOnly+`"`) {
				t.Errorf("a paired computer could %s on a person's device: %d %s", what, w.Code, w.Body)
			}
			after, err := s.backupService().LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before, after) {
				t.Errorf("a paired computer changed the backup settings.\nbefore: %+v\nafter:  %+v", before, after)
			}
		})
	}
}

// A paired computer switches backup on no more than off.
func TestAPairedComputerDoesNotSwitchBackupOnOnAPersonsDevice(t *testing.T) {
	s, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.PersonsDevice)
	if err := s.backupService().ChangeConfig(func(cfg *backup.Config) error { cfg.Enabled = false; return nil }); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, asTheComputer("PUT", "/api/backup/config", `{"enabled":true}`))
	if cfg, _ := s.backupService().LoadConfig(); w.Code != http.StatusForbidden || cfg.Enabled {
		t.Fatalf("a paired computer switched backup on: %d %s, enabled %v", w.Code, w.Body, cfg.Enabled)
	}
}

// What a person's device holds for others can be switched off, and on, from a
// paired computer, which may have the only switch for it. Nothing about the
// device's own backups changes with it.
func TestAPairedComputerStillSetsWhatAPersonsDeviceHoldsForOthers(t *testing.T) {
	s, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.PersonsDevice)
	want, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	for _, holds := range []bool{true, false} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, asTheComputer("PUT", "/api/backup/offer",
			fmt.Sprintf(`{"accepting":%t,"accepting_new_identities":%t}`, holds, holds)))
		cfg, err := s.backupService().LoadConfig()
		if err != nil {
			t.Fatal(err)
		}
		if w.Code != http.StatusOK || cfg.Offer.Accepting != holds || cfg.Offer.AcceptingNewIdentities != holds {
			t.Fatalf("asked from a paired computer to hold for others: %v, it answered %d %s and holds %+v", holds, w.Code, w.Body, cfg.Offer)
		}
		want.Offer = cfg.Offer
		if !reflect.DeepEqual(want, cfg) {
			t.Fatalf("more than the offer changed.\nwant: %+v\ngot:  %+v", want, cfg)
		}
	}
}

// A paired computer still reads the settings and the status of a person's
// device, and the person at that device still changes them.
func TestAPersonsBackupSettingsAreReadAnywhereAndChangedOnTheirDevice(t *testing.T) {
	s, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.PersonsDevice)
	for _, path := range []string{"/api/backup/config", "/api/backup/status", "/api/backup/offer", "/api/backup/held"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, asTheComputer("GET", path, ""))
		if w.Code != http.StatusOK {
			t.Errorf("a paired computer could not read %s: %d %s", path, w.Code, w.Body)
		}
	}
	for _, ask := range []struct{ method, path, body string }{
		everyBackupSetting["switch backup off"], everyBackupSetting["add a place by its route"],
		everyBackupSetting[holdForOthers], everyBackupSetting["remove a place"],
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, ownerRequest(ask.method, ask.path, strings.NewReader(ask.body), s))
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
			t.Errorf("the person at the device was refused %s %s: %d %s", ask.method, ask.path, w.Code, w.Body)
		}
	}
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled || !cfg.Offer.Accepting || len(cfg.Destinations) != 1 || cfg.Destinations[0].ID != "new" {
		t.Fatalf("what the person set is not what is stored: %+v", cfg)
	}
}

// On a machine that is owned there is nobody at the device: a computer paired
// with it is how its owner changes the backup settings, and it changes them.
func TestAnOwnerSetsAMachinesBackupFromAPairedComputer(t *testing.T) {
	for what, ask := range everyBackupSetting {
		t.Run(what, func(t *testing.T) {
			_, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.Machine)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, asTheComputer(ask.method, ask.path, ask.body))
			if w.Code == http.StatusForbidden {
				t.Errorf("the owner's computer may not %s on the owner's machine: %d %s", what, w.Code, w.Body)
			}
		})
	}
	s, router, asTheComputer := anIdentityAgentWithBackupsOn(t, devicekind.Machine)
	for _, what := range []string{"switch backup off", "add a place by its route", holdForOthers, "remove a place"} {
		ask := everyBackupSetting[what]
		w := httptest.NewRecorder()
		router.ServeHTTP(w, asTheComputer(ask.method, ask.path, ask.body))
		if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
			t.Errorf("the owner's computer could not %s: %d %s", what, w.Code, w.Body)
		}
	}
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Enabled || !cfg.Offer.Accepting || len(cfg.Destinations) != 1 || cfg.Destinations[0].ID != "new" {
		t.Fatalf("what the owner set from the computer is not what is stored: %+v", cfg)
	}
}
