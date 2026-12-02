package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/backup"
	"identity-agent-core/login"
	"identity-agent-core/relay"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// keepsItsOwnSeed fails unless s, asked whether anything depends on the seed
// it made, says why in the words wanted, and a person's seed handed to it by
// the route is then refused with nothing changed.
func keepsItsOwnSeed(t *testing.T, s *CoreServer, why string) {
	t.Helper()
	own, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	said := s.nothingOutsideHoldsThisMachinesSeed()
	if said == nil || !strings.Contains(said.Error(), why) {
		t.Fatalf("asked whether anything depends on its seed it said %v; want %q", said, why)
	}
	w := handsOver(t, s)
	if w.Code != http.StatusConflict {
		t.Fatalf("a person's seed was not refused: %d %s", w.Code, w.Body)
	}
	if after, err := secureenclave.LoadRootSeed(s.DataDir); err != nil || !bytes.Equal(after, own) {
		t.Fatalf("a refused seed changed the one stored (%v)", err)
	}
	if secureenclave.SeedCameFromAPhrase(s.DataDir) {
		t.Fatal("a refused seed left the stored one recorded as from a phrase")
	}
}

// Each thing that depends on a seed a machine made for itself keeps that
// seed, one at a time, on a device that would otherwise take its person's.
func TestASeedMadeHereStaysForEachThingThatDependsOnIt(t *testing.T) {
	rl := aPhonesWorld(t)
	for name, c := range map[string]struct {
		make func(t *testing.T, s *CoreServer)
		why  string
	}{
		"an owner sealed in": {func(t *testing.T, s *CoreServer) { sealTestOwner(t, s) }, "has an owner sealed in"},
		"a front end for an Identity Agent kept elsewhere": {func(t *testing.T, s *CoreServer) {
			if err := s.beAFrontEndFor(AFrontEndFor{AgentAID: "EELSEWHERE", AgentURL: "https://elsewhere.example"}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { frontEndLock.Lock(); forgetTheCachedFrontEnd(); frontEndLock.Unlock() })
		}, "front end for an Identity Agent kept elsewhere"},
		"a founding under way": {func(t *testing.T, s *CoreServer) {
			if _, _, err := s.DataStore.(*store.SQLiteStore).OfferFoundingExchange(store.FoundingExchange{
				ID: "an-exchange", Kind: store.ExchangeKindFounding, Salt: []byte{1, 2, 3}, DerivationIndex: 3000001,
			}); err != nil {
				t.Fatal(err)
			}
		}, "a founding or a restore is under way"},
		"a claim expected": {func(t *testing.T, s *CoreServer) {
			expectedClaim.Lock()
			expectedClaim.set, expectedClaim.token = true, "a-code"
			expectedClaim.Unlock()
			t.Cleanup(resetExpectedClaimForTest)
		}, "waiting to be claimed or restored"},
		"an index in another pool": {func(t *testing.T, s *CoreServer) {
			if _, err := s.DataStore.AllocateNextRelationshipIndex("contacts"); err != nil {
				t.Fatal(err)
			}
		}, `in the "contacts" pool`},
		"a sign-in relationship": {func(t *testing.T, s *CoreServer) {
			if err := s.loginHandler.Store.Put(login.SiteRelationship{SiteAID: "ESITE", PairwiseAID: "EPAIR"}); err != nil {
				t.Fatal(err)
			}
		}, "a sign-in relationship"},
		"an asset": {func(t *testing.T, s *CoreServer) {
			if s.assetHandler == nil {
				t.Skip("this build holds no assets")
			}
			if err := s.assetHandler.Store.UpsertAsset(asset.Asset{ID: "an-asset"}); err != nil {
				t.Fatal(err)
			}
		}, "an asset's key"},
		"a backup run": {func(t *testing.T, s *CoreServer) {
			if err := s.backupService().ConfigStore.AppendHistory(backup.HistoryEntry{
				ID: "a-run", Timestamp: time.Now().UTC().Format(time.RFC3339), Success: true}); err != nil {
				t.Fatal(err)
			}
		}, "a backup was written"},
		"a public address at a relay": {func(t *testing.T, s *CoreServer) {
			if err := saveRelayEnrollment(s.DataDir, publicRelay.record, storedRelayEnrollment{
				BaseURL: "https://public.example", AID: "EPUBLIC",
				Allocations: []relay.Allocation{{Kind: relay.KindName, Label: "acme"}}}); err != nil {
				t.Fatal(err)
			}
		}, "a public address at a relay"},
		"a relay enrolment record that cannot be read": {func(t *testing.T, s *CoreServer) {
			// The relay session is ended first, and the record written under
			// its lock: a running session records the addresses it holds and
			// would write a readable record over this one.
			s.nextRelayGeneration()
			s.relayRecordMu.Lock()
			defer s.relayRecordMu.Unlock()
			if err := os.WriteFile(filepath.Join(s.DataDir, relayEnrollmentFileName), []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		}, "relay enrolment could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			s := aStartedDevice(t, rl)
			if err := s.nothingOutsideHoldsThisMachinesSeed(); err != nil {
				t.Fatalf("a started device with nothing made is said to depend on its seed: %v", err)
			}
			c.make(t, s)
			keepsItsOwnSeed(t, s, c.why)
		})
	}
}

// A failed backup run is nothing written under the seed, and does not keep it.
func TestAFailedBackupRunDoesNotKeepASeedMadeHere(t *testing.T) {
	s := aStartedDevice(t, aPhonesWorld(t))
	if err := s.backupService().ConfigStore.AppendHistory(backup.HistoryEntry{
		ID: "a-failed-run", Timestamp: time.Now().UTC().Format(time.RFC3339), Success: false, Error: "no destination"}); err != nil {
		t.Fatal(err)
	}
	if w := handsOver(t, s); w.Code != http.StatusCreated {
		t.Fatalf("the person's seed was refused for a backup run that wrote nothing: %d %s", w.Code, w.Body)
	}
}

// A recovery waiting out its window on a device keeps the device's own seed
// until it finishes: the restore writes the seed itself.
func TestASeedMadeHereStaysWhileARecoveryIsUnderWay(t *testing.T) {
	rl := aPhonesWorld(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	archive, _ := theCopyKeptOnTheDevice(t, phone, "kept.iab")

	tablet := aStartedDevice(t, rl)
	rt := tablet.buildRouter()
	w := httptest.NewRecorder()
	rt.ServeHTTP(w, local("PUT", "/api/recovery/restore-wait", `{"wait":true}`))
	if w.Code != http.StatusOK {
		t.Fatalf("turning the wait on: %d %s", w.Code, w.Body)
	}
	body, _ := json.Marshal(map[string]any{"archive_b64": base64.StdEncoding.EncodeToString(archive), "mnemonic": sealTestMnemonic})
	w = httptest.NewRecorder()
	rt.ServeHTTP(w, local("POST", "/api/recovery/start", string(body)))
	if w.Code != http.StatusCreated {
		t.Fatalf("starting a recovery: %d %s", w.Code, w.Body)
	}
	keepsItsOwnSeed(t, tablet, "a recovery is under way")
}

// Status shows a run that was recorded as verified by this device's key as
// not verified, where only this device opens what it writes, and leaves the
// record on disk as it was written. A run verified at creation with its
// content key, and any run on a device whose seed is from a phrase, are shown
// as recorded.
func TestStatusDoesNotCallVerifiedARunOnlyThisDeviceCouldOpen(t *testing.T) {
	runs := []backup.HistoryEntry{
		{ID: "at-creation", Timestamp: "2026-11-02T00:00:00Z", Success: true, Verified: true, VerifiedBy: backup.VerifiedByContentKeyAtCreation},
		{ID: "this-device", Timestamp: "2026-11-01T00:00:00Z", Success: true, Verified: true, VerifiedBy: backup.VerifiedByThisDeviceKey},
	}
	shown := func(t *testing.T, s *CoreServer) map[string]backup.HistoryEntry {
		t.Helper()
		for i := len(runs) - 1; i >= 0; i-- {
			if err := s.backupService().ConfigStore.AppendHistory(runs[i]); err != nil {
				t.Fatal(err)
			}
		}
		out := map[string]backup.HistoryEntry{}
		for _, h := range backupStatusAtTheDevice(t, s).History {
			out[h.ID] = h
		}
		return out
	}

	aPhonesWorld(t)
	own := aCoreThatHoldsItsKey(t)
	if _, err := ensureRootSeed(own.DataDir); err != nil {
		t.Fatal(err)
	}
	foundsWithTheWordsKey(t, own)
	got := shown(t, own)
	if h := got["this-device"]; h.Verified || h.VerifiedBy != "" {
		t.Fatalf("a run only this device could open is shown as verified: %+v", h)
	}
	if h := got["at-creation"]; !h.Verified || h.VerifiedBy != backup.VerifiedByContentKeyAtCreation {
		t.Fatalf("a run verified at creation is not shown as recorded: %+v", h)
	}
	kept, err := own.backupService().ConfigStore.LoadHistory()
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range kept {
		if h.ID == "this-device" && (!h.Verified || h.VerifiedBy != backup.VerifiedByThisDeviceKey) {
			t.Fatalf("the record on disk was rewritten: %+v", h)
		}
	}

	person := aPersonsOwnIdentity(t)
	if h := shown(t, person)["this-device"]; !h.Verified || h.VerifiedBy != backup.VerifiedByThisDeviceKey {
		t.Fatalf("on a device whose seed is from a phrase a verified run is not shown as recorded: %+v", h)
	}
}
