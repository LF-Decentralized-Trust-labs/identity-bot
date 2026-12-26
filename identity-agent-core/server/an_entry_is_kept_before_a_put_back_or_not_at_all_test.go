package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"identity-agent-core/internal/coretypes"
	"identity-agent-core/recovery"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// asItIsSaved calls during, once, as a revocation is saved: its anchor is
// signed, and is not in the log yet.
type asItIsSaved struct {
	store.Store
	once   *sync.Once
	during func()
}

func (s asItIsSaved) KeepCredentialEvent(ev store.CredentialTELEvent, anchor *store.EventRecord) error {
	if ev.Kind == "rev" {
		s.once.Do(s.during)
	}
	return s.Store.KeepCredentialEvent(ev, anchor)
}

// aRecoveryOfAnIssuer is a person's device onto which an identity that issued
// a machine its grant was imported and not rotated, started again since, so
// its engine holds the key log. It answers the device, the recovery's id and
// the grant.
func aRecoveryOfAnIssuer(t *testing.T, beforeItStarts ...func(*CoreServer)) (s *CoreServer, id, grant string) {
	t.Helper()
	return aRecoveryOfAnIssuerThat(t, func(*CoreServer) {}, beforeItStarts...)
}

// aRecoveryOfAnIssuerThat is aRecoveryOfAnIssuer, whose old device did before
// ahead of its backup.
func aRecoveryOfAnIssuerThat(t *testing.T, before func(*CoreServer), beforeItStarts ...func(*CoreServer)) (s *CoreServer, id, grant string) {
	t.Helper()
	updatesAreKept(t)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	r := &anImportedRecovery{rl: rl, front: frontOf(t, bob)}
	old := aStartedDevice(t, rl)
	if w := handsOver(t, old); w.Code != http.StatusCreated {
		t.Fatalf("handoff: %d %s", w.Code, w.Body)
	}
	aPersonsWitnessedIdentityOn(t, old, bob)
	pub := verkeyOf(theWordsKey(t, 7))
	grant, err := old.issueControllerGrant(ControllerGrant{ControllerAID: pub, PublicKey: pub, Label: "a laptop", Grade: "software"},
		coretypes.Authority{})
	if err != nil {
		t.Fatal(err)
	}
	before(old)
	takesTheFounding(t, old, bob)
	archive, _ := theCopyKeptOnTheDevice(t, old, "kept.iab")
	old.Stop()

	fresh := aStartedDevice(t, rl)
	pointTheBootstrapPoolAt(t, bob.witnessKey, r.front.url)
	stopsBeforeItsRotation(fresh)
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code == http.StatusOK {
		t.Fatal("the recovery finished without its rotation")
	}
	id = theOnlySession(t, fresh).ID
	dir := diskOf(t, fresh.DataDir)
	fresh.Stop()
	return r.startedOn(t, dir, beforeItStarts...), id, grant
}

func asksFor(s *CoreServer, path, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local(http.MethodPost, path, body))
	return w
}

func eventsAndStatus(t *testing.T, s *CoreServer, grant string) (int, string) {
	t.Helper()
	cred, err := s.DataStore.GetCredential(grant)
	if err != nil || cred == nil {
		t.Fatalf("the grant is not here: %v", err)
	}
	events, err := s.DataStore.GetEvents(cred.IssuerAID)
	if err != nil {
		t.Fatal(err)
	}
	return len(events), cred.Status
}

// A withdrawal being saved when its recovery is abandoned stays: the abandon
// is refused, then and after it, and the recovery finishes with the withdrawal
// in the log.
func TestAWithdrawalBeingSavedIsNotTakenByAnAbandon(t *testing.T) {
	var abandon func()
	s, id, grant := aRecoveryOfAnIssuer(t, func(s *CoreServer) {
		s.recoveryService() // made with the store as it is, which a put-back needs
		endWhatNewStarted(t, s)
		replaceStore(t, s, asItIsSaved{Store: s.DataStore, once: new(sync.Once), during: func() { abandon() }})
	})
	had, _ := eventsAndStatus(t, s, grant)
	var atOnce error
	abandon = func() { atOnce = s.recoveryService().Abandon(id) }
	if w := asksFor(s, "/api/credentials/"+grant+"/revoke", ""); w.Code != http.StatusOK {
		t.Fatalf("withdrawing it: %d %s", w.Code, w.Body)
	}
	var cannot *recovery.ErrCannotAbandon
	if !errors.As(atOnce, &cannot) {
		t.Errorf("abandoned while the withdrawal was being saved: %v", atOnce)
	}
	if w := abandons(t, s, id, local); w.Code != http.StatusConflict {
		t.Errorf("abandoned after it: %d %s", w.Code, w.Body)
	}
	if n, status := eventsAndStatus(t, s, grant); n != had+1 || status != "revoked" {
		t.Fatalf("the log holds %d events, and held %d; the grant is %s", n, had, status)
	}
	if w := activateAgain(t, s, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("the recovery does not finish: %d %s", w.Code, w.Body)
	}
	if n, status := eventsAndStatus(t, s, grant); n != had+2 || status != "revoked" {
		t.Errorf("recovered, the log holds %d events, and held %d; the grant is %s", n, had, status)
	}
}

// While a recovery is put back no entry is written, by a request or by
// background work: each route answers the code a front end keys on, and the
// log stays as it was.
func TestNoEntryIsWrittenWhileARecoveryIsPutBack(t *testing.T) {
	s, id, grant := aRecoveryOfAnIssuer(t)
	aid := s.thisIdentityAgentsIdentifier()
	had, _ := eventsAndStatus(t, s, grant)
	claims, _ := json.Marshal(map[string]any{"schema_said": schemas.EmployeeAuthorization.SAID, "holder_aid": "Eemployee",
		"claims": map[string]any{"org_name": "Acme", "org_aid": aid, "employee_name": "Ann", "role": "Clerk"}})
	svc, asked := s.recoveryService(), false
	hold := svc.HoldTheLists
	svc.HoldTheLists = func() func() {
		if !asked {
			asked = true
			for path, body := range map[string]string{
				"/api/credentials/" + grant + "/revoke": "",
				"/api/interact":                         `{"name":"` + aid + `","data":[{"d":"x"}]}`,
				"/api/credential/issue":                 string(claims),
			} {
				w := asksFor(s, path, body)
				var got ErrorResponse
				_ = json.Unmarshal(w.Body.Bytes(), &got)
				if w.Code != http.StatusConflict || got.Code != recovery.CodeAnotherRecoveryIsUnderWay {
					t.Errorf("%s answers %d %s", path, w.Code, w.Body)
				}
			}
			if n, status := eventsAndStatus(t, s, grant); n != had || status != "issued" {
				t.Errorf("asked by requests: %d events, and there were %d; the grant is %s", n, had, status)
			}
			// A withdrawal recorded and not in the log yet is written by the
			// next turn of the background work.
			if err := s.DataStore.UpdateCredentialStatus(grant, "revoked"); err != nil {
				t.Error(err)
			}
			s.recordRemovalsNotInTheLog()
			if n, _ := eventsAndStatus(t, s, grant); n != had {
				t.Errorf("written by background work: %d events, and there were %d", n, had)
			}
		}
		return hold()
	}
	if w := abandons(t, s, id, local); w.Code != http.StatusOK || !asked {
		t.Fatalf("not abandoned: %d %s; asked %t", w.Code, w.Body, asked)
	}
	nothingWasMadeOn(t, s)
}
