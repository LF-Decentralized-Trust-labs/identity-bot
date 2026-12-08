package server

import (
	"crypto/ed25519"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
)

// scheduledArchivesIn runs the schedule the way an open machine does, with its
// seed provider set from its own root seed, and returns what dest received.
func scheduledArchivesIn(t *testing.T, s *CoreServer, router http.Handler, ask func() *http.Request, dest string) [][]byte {
	t.Helper()
	sch := s.backupService().Scheduler
	sch.SetDebounceInterval(10 * time.Millisecond)
	sch.SetSeedProvider(func() ([]byte, error) { return secureenclave.LoadRootSeed(s.DataDir) })
	before := len(readArchives(t, dest))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, ask())
	if w.Code != http.StatusOK {
		t.Fatalf("asking for a scheduled run: %d %s", w.Code, w.Body)
	}
	deadline := time.Now().Add(20 * time.Second)
	for len(readArchives(t, dest)) == before && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	sch.Wait()
	got := readArchives(t, dest)
	if len(got) == before {
		t.Fatal("the scheduled run sent nothing to the destination")
	}
	return got
}

func readArchives(t *testing.T, dir string) [][]byte {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	var out [][]byte
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".iab") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw)
	}
	return out
}

func writerOf(t *testing.T, s *CoreServer) ed25519.PublicKey {
	t.Helper()
	k, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

// On a machine with owners, a destination a controller added receives only
// archives every slot of which is sealed to an owner: the machine's own seed
// does not open them, and an owner's phrase restores them. Status says they
// were verified at creation with the content key.
func TestADestinationAControllerAddedHoldsOnlyWhatAnOwnerOpens(t *testing.T) {
	s := aRentedMachine(t, true, 13)
	cfg, _ := s.backupService().LoadConfig()
	cfg.Enabled = true
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	router := s.buildRouter()

	dest := t.TempDir()
	w := httptest.NewRecorder()
	router.ServeHTTP(w, asThatMachineTo(t, rentedMachineAID, aid, "POST", "/api/backup/destinations",
		`{"destination":{"id":"chosen","type":"local_path","enabled":true,"local_path":"`+dest+`"}}`,
		seed, "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("a controller could not add a destination: %d %s", w.Code, w.Body)
	}

	archives := scheduledArchivesIn(t, s, router, func() *http.Request {
		return asThatMachineTo(t, rentedMachineAID, aid, "POST", "/api/backup/trigger", "", seed, "", time.Time{})
	}, dest)
	machineSeed, _ := secureenclave.LoadRootSeed(s.DataDir)
	for _, raw := range archives {
		arch, err := backup.DecodeArchive(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !backup.OnlyOwnersCanOpen(arch.Manifest) {
			t.Fatalf("a destination received an archive with another way in: %+v", arch.Manifest.KeySlots)
		}
		if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{BIP39Seed: machineSeed}); err == nil {
			t.Fatal("the machine's own seed opens what it sent to a destination")
		}
		if _, err := recovery.RestoreFromArchive(raw, recovery.OpenRequest{
			Mnemonic: sealTestMnemonic, ExpectedWriterKey: writerOf(t, s),
		}); err != nil {
			t.Fatalf("the owner's phrase does not restore it: %v", err)
		}
	}

	st, err := s.backupService().Status()
	if err != nil {
		t.Fatal(err)
	}
	// Nothing here reopens it. It was checked at creation with its content
	// key, and status does not call that verified: it says the backup is
	// written and no owner has opened one yet.
	if st.LastVerifiedAt != "" || st.VerifiedBy != "" || st.OwnersCheck == nil ||
		st.OwnersCheck.State != backup.WrittenNotYetOpenedByAnOwner {
		t.Fatalf("verified at %q by %q, owners' check %+v", st.LastVerifiedAt, st.VerifiedBy, st.OwnersCheck)
	}
	if len(st.History) == 0 || !st.History[0].CheckedAtCreation {
		t.Fatalf("the run is not recorded as checked at creation: %+v", st.History)
	}
	if st.Health == "red" {
		t.Fatalf("health is red for a fresh, verified copy: %+v", st)
	}
}

// An Identity Agent with an identity, no owner to seal to, and a root seed it
// made for itself, which no recovery words make, writes no backup: nothing but
// that machine could open one (ADR-029 Amendment 10, decision 7). The schedule's run and a copy asked
// for by name are both refused by the code nothing_else_could_open_it, nothing
// reaches the destination or the device, and status says "not backed up" with
// that reason and calls nothing verified.
func TestAnIdentityAgentWithNoOwnerAndASeedOfItsOwnWritesNoBackup(t *testing.T) {
	s := aRentedMachine(t, false, 14)
	dest := t.TempDir()
	cfg, _ := s.backupService().LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []backup.Destination{{ID: "d", Type: backup.DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	sch := s.backupService().Scheduler
	sch.SetDebounceInterval(10 * time.Millisecond)
	sch.SetSeedProvider(func() ([]byte, error) { return secureenclave.LoadRootSeed(s.DataDir) })
	router := s.buildRouter()
	for what, ask := range map[string]*http.Request{
		"a scheduled run":          local("POST", "/api/backup/trigger", ""),
		"a copy asked for by name": local("POST", "/api/backup/export", `{"dest_path":"kept.iab"}`),
	} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, ask)
		if w.Code != http.StatusConflict || codeOfTheAnswer(w) != backup.CodeNothingElseCouldOpenIt {
			t.Fatalf("%s was not refused by its code: %d %s", what, w.Code, w.Body)
		}
	}
	// And a run the schedule makes by itself writes nothing either.
	if _, err := s.backupService().ExportWithReason("", "", "", nil, "daily_timer"); !errors.Is(err, backup.ErrNothingElseCouldOpenIt) {
		t.Fatalf("a scheduled export: %v", err)
	}
	sch.Wait()
	if got := readArchives(t, dest); len(got) != 0 {
		t.Fatalf("%d archive(s) reached the destination", len(got))
	}
	if kept, _ := os.ReadDir(filepath.Join(s.DataDir, "exports")); len(kept) != 0 {
		t.Fatalf("%d archive(s) were written to the device: %v", len(kept), kept)
	}
	st := backupStatusAtTheDevice(t, s)
	if st.NotBackedUp == nil || st.NotBackedUp.Code != backup.CodeNothingElseCouldOpenIt ||
		st.NotBackedUp.Reason != backup.WhyNothingElseCouldOpenIt {
		t.Fatalf("status does not say why this machine is not backed up: %+v", st.NotBackedUp)
	}
	if st.VerifiedBy != "" || st.LastVerifiedAt != "" || st.LastBackupAt != "" || st.OwnersCheck != nil {
		t.Fatalf("status of a machine that writes no backup: verified by %q at %q, last backup %q, owners' check %+v",
			st.VerifiedBy, st.LastVerifiedAt, st.LastBackupAt, st.OwnersCheck)
	}
}

// An Identity Agent with a sealed owner and no key to seal its backups to
// sends its destinations nothing, rather than archives its own seed opens,
// and says why in status. Driven through the schedule.
func TestAnOwnerWithNoSealKeyMeansNothingIsSent(t *testing.T) {
	s := aRentedMachine(t, false, 15)
	sealTestOwner(t, s)
	dest := t.TempDir()
	cfg, _ := s.backupService().LoadConfig()
	cfg.Enabled = true
	cfg.Destinations = []backup.Destination{{ID: "d", Type: backup.DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	sch := s.backupService().Scheduler
	sch.SetDebounceInterval(10 * time.Millisecond)
	sch.SetSeedProvider(func() ([]byte, error) { return secureenclave.LoadRootSeed(s.DataDir) })

	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/trigger", ""))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "no key to seal") {
		t.Fatalf("asking for a run was not told why it cannot happen: %d %s", w.Code, w.Body)
	}

	// The schedule runs anyway, as the daily timer would.
	sch.TriggerEvent("daily_timer")
	time.Sleep(100 * time.Millisecond)
	sch.Wait()
	if got := readArchives(t, dest); len(got) != 0 {
		t.Fatalf("%d archives reached a destination", len(got))
	}
	st, err := s.backupService().Status()
	if err != nil {
		t.Fatal(err)
	}
	if st.Protection != backup.ErrOwnerGaveNoSealKey.Error() {
		t.Fatalf("status does not say why nothing is sent: %q", st.Protection)
	}
	if len(st.History) == 0 || st.History[0].Success {
		t.Fatal("the refused run is not recorded")
	}
}
