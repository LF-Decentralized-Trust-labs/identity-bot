package server

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

// The owner bytes sit beside the recipient keys, in the same order, and are
// written into every archive header and into the sealed volume's recovery
// token. They are set with the keys when a machine is paired, so writing the
// backup configuration may change neither.

const (
	theOwnersKey   = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	theOwnersBytes = "dGhlLW93bmVycy1pZGVudGl0eS1ieXRlcw=="
	otherBytes     = "c29tZWJvZHktZWxzZXMtaWRlbnRpdHktYnl0ZXM="
)

func aMachineSealingToItsOwner(t *testing.T) (*CoreServer, http.Handler, func(body string) *http.Request) {
	t.Helper()
	s := aRentedMachine(t, true, 11)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.SetSealRecipients([]string{theOwnersKey}, []string{theOwnersBytes})
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	put := func(body string) *http.Request {
		return asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), aid, "PUT", "/api/backup/config", body, seed, "", time.Time{})
	}
	return s, s.buildRouter(), put
}

func TestConfigCannotChangeWhichOwnerTheArchivesName(t *testing.T) {
	s, router, put := aMachineSealingToItsOwner(t)

	w := httptest.NewRecorder()
	router.ServeHTTP(w, put(`{"seal_to_public_keys_b64":["`+theOwnersKey+`"],`+
		`"seal_to_owner_bytes_b64":["`+otherBytes+`"]}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("the owner bytes written into every archive were changed by configuration: %d %s",
			w.Code, w.Body)
	}

	after, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(after.SealToPublicKeysB64, []string{theOwnersKey}) ||
		!slices.Equal(after.SealToOwnerBytesB64, []string{theOwnersBytes}) {
		t.Fatalf("the refused change was saved: keys %v, owner bytes %v",
			after.SealToPublicKeysB64, after.SealToOwnerBytesB64)
	}
}

func TestConfigWithTheOwnerUnchangedStillSaves(t *testing.T) {
	s, router, put := aMachineSealingToItsOwner(t)

	// Sent unchanged, and left out: both save the setting that did change.
	for _, body := range []string{
		`{"seal_to_public_keys_b64":["` + theOwnersKey + `"],` +
			`"seal_to_owner_bytes_b64":["` + theOwnersBytes + `"],"wifi_only_tier23":true}`,
		`{"schedule_daily":true}`,
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, put(body))
		if w.Code != http.StatusOK {
			t.Fatalf("a setting that opens nothing was refused: %d %s", w.Code, w.Body)
		}
	}

	after, err := s.backupService().LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !after.WifiOnlyTier23 || !after.ScheduleDaily {
		t.Fatalf("the permitted change was not saved: %+v", after)
	}
	if !slices.Equal(after.SealToOwnerBytesB64, []string{theOwnersBytes}) {
		t.Fatalf("the owner bytes changed: %v", after.SealToOwnerBytesB64)
	}
}
