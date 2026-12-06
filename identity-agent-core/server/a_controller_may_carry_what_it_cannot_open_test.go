package server

import (
	"bytes"
	"crypto/ed25519"
	"identity-agent-core/secureenclave/seedwraptest"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

const ownersCopyRoute = "/api/backup/owners-copy"

// aRentedMachine is an Identity Agent with a root seed of its own and a store
// to back up. When owned, it was given the owner's key to seal backups to, as
// adoption gives it; the owner's recovery phrase is sealTestMnemonic.
// rentedMachineAID is the identity aRentedMachine founded, which a controller's
// request names as the Identity Agent it is for.
const rentedMachineAID = "EARentedMachinesOwnIdentity00000000000000000"

func aRentedMachine(t *testing.T, owned bool, own byte) *CoreServer {
	t.Helper()
	s := newAuthTestServer(t)
	ds, err := store.NewSQLiteStore(s.DataDir)
	if err != nil {
		t.Skipf("data store unavailable: %v", err)
	}
	t.Cleanup(func() { ds.Close() })
	s.DataStore = ds
	machineSeed := bytes.Repeat([]byte{own}, 64)
	if err := seedwraptest.ThisMachinesOwnSeedIs(s.DataDir, machineSeed); err != nil {
		t.Fatal(err)
	}
	// A machine that takes backups is founded: it holds the identity its own
	// seed derives.
	key, err := deviceFoundingPath.SigningSeed(machineSeed, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordAFixtureIdentity(ds, store.IdentityState{AID: rentedMachineAID, PublicKey: verkeyOf(key)}); err != nil {
		t.Fatal(err)
	}
	if owned {
		ownerSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
		if err != nil {
			t.Fatal(err)
		}
		pub, err := backup.DeriveSealPublicKey(ownerSeed)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.recordBackupSealKeys([]string{backup.EncodeB64(pub)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// The case the route exists for. The owner's desktop, a controller of the
// machine, asks for the backup and receives a complete archive that the owner's
// recovery phrase restores and that nothing the machine or the controller holds
// opens. Making it sends nothing to the destinations and leaves the chain the
// next scheduled delta builds on as it was.
func TestAControllerCarriesHomeABackupOnlyTheOwnerCanOpen(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	dest := t.TempDir()
	cfg, _ := s.backupService().LoadConfig()
	cfg.Destinations = []backup.Destination{{ID: "d", Type: backup.DestLocalPath, Enabled: true, LocalPath: dest}}
	if err := s.backupService().SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	chainBefore, _ := s.backupService().ConfigStore.LoadDeltaState()

	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, asThatMachineTo(t, rentedMachineAID, aid, "POST", ownersCopyRoute, "", seed, "", time.Time{}))
	if w.Code != http.StatusOK {
		t.Fatalf("an honest controller was refused the owner's backup: %d %s", w.Code, w.Body)
	}
	raw := w.Body.Bytes()
	if got := w.Header().Get("Content-Length"); got != strconv.Itoa(len(raw)) {
		t.Fatalf("Content-Length %q for %d bytes", got, len(raw))
	}
	if digest, _ := backup.DigestSection(raw); w.Header().Get(ArchiveDigestHeader) != digest {
		t.Fatal("the digest named is not the digest of the bytes sent")
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), ".iab") {
		t.Fatalf("no name for the file: %q", w.Header().Get("Content-Disposition"))
	}

	arch, err := backup.DecodeArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	if arch.Manifest.SnapshotType != backup.SnapshotFull || !arch.Manifest.SelfSufficient {
		t.Fatalf("handed a %s archive (self-sufficient %v)", arch.Manifest.SnapshotType, arch.Manifest.SelfSufficient)
	}
	if !backup.OnlyOwnersCanOpen(arch.Manifest) {
		t.Fatalf("handed an archive with a way in other than the owner's: %+v", arch.Manifest.KeySlots)
	}

	machineSeed, _ := secureenclave.LoadRootSeed(s.DataDir)
	if _, _, err := backup.OpenArchive(raw, backup.OpenRequest{BIP39Seed: machineSeed}); err == nil {
		t.Fatal("the machine's own seed opens the copy a controller carries")
	}
	signing, err := secureenclave.BackupSigningKey(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := recovery.RestoreFromArchive(raw, recovery.OpenRequest{
		Mnemonic:          sealTestMnemonic,
		ExpectedWriterKey: signing.Public().(ed25519.PublicKey),
	}); err != nil {
		t.Fatalf("the owner's phrase does not restore what the controller carried: %v", err)
	}

	if entries, _ := os.ReadDir(dest); len(entries) != 0 {
		t.Fatalf("the copy was also sent to a destination: %d files", len(entries))
	}
	chainAfter, _ := s.backupService().ConfigStore.LoadDeltaState()
	if chainAfter.ChainDigestQB64 != chainBefore.ChainDigestQB64 || chainAfter.LastFullAt != chainBefore.LastFullAt {
		t.Fatal("making the copy moved the chain the next scheduled delta builds on")
	}
}

// A machine that can open its own backups, here because it holds its own seed
// and was never given an owner's key, does not hand one to a controller.
func TestAnArchiveTheMachineCanOpenIsNotHandedToAController(t *testing.T) {
	s := aRentedMachine(t, false, 8)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, asThatMachineTo(t, rentedMachineAID, aid, "POST", ownersCopyRoute, "", seed, "", time.Time{}))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected a refusal, got %d (%d bytes)", w.Code, w.Body.Len())
	}
	if !strings.Contains(w.Body.String(), refusedOwnersCopy) {
		t.Fatalf("the refusal does not say where the backup can be saved from: %s", w.Body)
	}
	if backup.LooksLikeAnArchive(w.Body.Bytes()) {
		t.Fatal("an archive was sent with the refusal")
	}
}

// A controller of one machine cannot fetch another machine's backup, and a
// caller that is neither the owner nor a controller gets nothing.
func TestOnlyThisMachinesOwnerAndControllersGetItsCopy(t *testing.T) {
	a := aRentedMachine(t, true, 9)
	b := aRentedMachine(t, true, 10)
	aid, seed := anAuthorisedMachine(t, a, GradeEnrolled)

	w := httptest.NewRecorder()
	b.buildRouter().ServeHTTP(w, asThatMachineTo(t, rentedMachineAID, aid, "POST", ownersCopyRoute, "", seed, "", time.Time{}))
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("a controller of another machine got %d", w.Code)
	}
	if backup.LooksLikeAnArchive(w.Body.Bytes()) {
		t.Fatal("another machine's controller was sent an archive")
	}

	w = httptest.NewRecorder()
	b.buildRouter().ServeHTTP(w, remote("POST", ownersCopyRoute, ""))
	if w.Code != http.StatusUnauthorized && w.Code != http.StatusForbidden {
		t.Fatalf("a caller that is neither owner nor controller got %d", w.Code)
	}
	if backup.LooksLikeAnArchive(w.Body.Bytes()) {
		t.Fatal("a stranger was sent an archive")
	}
}

// The routes that hand over an archive the machine could open stay closed to a
// controller; only the owner's copy is open (ADR-050).
func TestOnlyTheOwnersCopyIsOpenToAController(t *testing.T) {
	if why, closed := isOwnerOnly("POST", ownersCopyRoute); closed {
		t.Fatalf("the owner's copy is closed to a controller: %s", why)
	}
	for _, route := range []string{"/api/backup/export", "/api/backup/pull/{destID}", "/api/recovery/retrieve"} {
		if _, closed := isOwnerOnly("POST", route); !closed {
			t.Errorf("POST %s is open to a controller", route)
		}
	}
}
