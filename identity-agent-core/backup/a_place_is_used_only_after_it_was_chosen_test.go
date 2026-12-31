package backup

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/store"
)

// aMachineThatCounts answers as a machine that holds backups, and counts what
// reaches it.
func aMachineThatCounts(t *testing.T) (url string, reached *atomic.Int64) {
	t.Helper()
	reached = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		reached.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"received":true}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, reached
}

// A machine the identity founded, an organisation's or a person's, is not a
// place for its backups until the person chooses it: asking what is owed and a
// run to the destinations add no place and send it nothing.
func TestAFoundedMachineIsNoPlaceUntilItIsChosen(t *testing.T) {
	for _, kind := range []string{"organization", "individual"} {
		t.Run(kind, func(t *testing.T) {
			svc, st := aPersonsDeviceWithAnIdentity(t)
			url, reached := aMachineThatCounts(t)
			if err := st.SaveAdoptedAgent(store.AdoptedAgent{AID: "EFounded", SignsAsAID: "EFounded",
				URL: url, Kind: kind, Standing: "anchored"}); err != nil {
				t.Fatal(err)
			}
			if err := svc.ChangeConfig(func(cfg *Config) error { cfg.Enabled = true; return nil }); err != nil {
				t.Fatal(err)
			}
			if svc.ABackupIsDue(time.Now()) {
				t.Error("a backup is owed with no place chosen")
			}
			if _, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer); err != nil {
				t.Fatal(err)
			}
			cfg, err := svc.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if len(cfg.Destinations) != 0 || reached.Load() != 0 {
				t.Errorf("a machine nobody chose became a place (%+v) and was reached %d times", cfg.Destinations, reached.Load())
			}

			// Chosen, it is used.
			if err := svc.ChangeConfig(func(cfg *Config) error {
				UpsertDestination(cfg, Destination{ID: "chosen", Type: DestPairedAgent, PairedURL: url, Enabled: true})
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if !svc.ABackupIsDue(time.Now()) {
				t.Error("no backup is owed to a place the person chose")
			}
			if _, err := svc.exportWithReason(testMnemonic, "", "", "", nil, ReasonDailyTimer); err != nil {
				t.Fatal(err)
			}
			if reached.Load() == 0 {
				t.Error("a place the person chose was sent nothing")
			}
		})
	}
}

// A place recorded before, added by an earlier version or by the person, stays
// as it is, on or off, and one that is on is still owed an archive.
func TestAPlaceRecordedBeforeStaysAsItIs(t *testing.T) {
	svc, _ := aPersonsDeviceWithAnIdentity(t)
	if err := os.WriteFile(svc.ConfigStore.configPath(), []byte(`{"enabled":true,"schedule_daily":true,"destinations":[`+
		`{"id":"paired:EFounded","type":"paired_agent","paired_url":"https://founded.example","enabled":true},`+
		`{"id":"mine","type":"local_path","local_path":"/mnt/drive","enabled":true},`+
		`{"id":"off","type":"local_path","local_path":"/mnt/other","enabled":false}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if !svc.ABackupIsDue(time.Now()) {
		t.Error("a place that was on is owed nothing")
	}
	// Written again by a later change, too.
	if err := svc.ChangeConfig(func(cfg *Config) error { cfg.DefaultTiers = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	cfg, err := svc.LoadConfig()
	if err != nil || len(cfg.Destinations) != 3 {
		t.Fatalf("the places are %+v (%v)", cfg.Destinations, err)
	}
	if d := cfg.Destinations; !d[0].Enabled || !d[1].Enabled || d[2].Enabled {
		t.Errorf("a place recorded before was switched: %+v", d)
	}
}
