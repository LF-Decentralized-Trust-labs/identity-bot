package watcher

import (
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/sqlitedb"
)

// An open duplicity alert is what holds the identifier, so it must outlive the
// watcher's store being closed and opened again.
func TestADuplicityAlertIsStillThereAfterTheStoreIsReopened(t *testing.T) {
	path := filepath.Join(t.TempDir(), "identity.db")
	if err := os.WriteFile(path, migratedDatabase(t), 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sqlitedb.Open(path, sqlitedb.Settings{ForeignKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	ws := NewService(NewSQLiteStore(db))
	if err := ws.Store.SetConfig("default_l2_url", deadWatcherURL); err != nil {
		db.Close()
		t.Fatal(err)
	}
	honest, rival := twoHistories(t)
	if res := verifying(t, ws, honest); res.Blocked {
		t.Fatalf("the first sighting was refused: %+v", res)
	}
	if res := verifying(t, ws, rival); !res.Blocked {
		t.Fatalf("the rival log was not refused: %+v", res)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := sqlitedb.Open(path, sqlitedb.Settings{ForeignKeys: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	again := NewService(NewSQLiteStore(reopened))
	alerts, err := again.DisclosableAlerts(honest.AID)
	if err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 {
		t.Fatalf("%d alerts after the store was reopened, want the one", len(alerts))
	}
	if !isDuplicity(alerts[0]) || alerts[0].Resolved || alerts[0].Evidence == "" {
		t.Fatalf("the reopened alert is not an open duplicity alert with evidence: %+v", alerts[0])
	}
	if res := verifying(t, again, rival); !res.Blocked {
		t.Fatalf("the reopened watcher accepted the rival log: %+v", res)
	}
	if alerts, err := again.DisclosableAlerts(honest.AID); err != nil || len(alerts) != 1 {
		t.Fatalf("presenting the rival again changed the alerts: %+v %v", alerts, err)
	}
}
