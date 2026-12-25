package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// refusedWithItsCode fails unless a route answered that a recovery has not ended.
func refusedWithItsCode(t *testing.T, what string, code int, body []byte) {
	t.Helper()
	var got ErrorResponse
	_ = json.Unmarshal(body, &got)
	if code != http.StatusConflict || got.Code != recovery.CodeAnotherRecoveryIsUnderWay {
		t.Errorf("%s answers %d %s", what, code, body)
	}
}

// aRecoveryBesideOtherLogs is a recovery onto a person's device that is imported
// and not rotated, where every kind of key log other than the identity's own can
// be written: with a contact, an owner identity's, the record identity's.
func aRecoveryBesideOtherLogs(t *testing.T) (s *CoreServer, id, grant, owner string, c *store.ContactRecord) {
	t.Helper()
	s, id, grant = aRecoveryOfAnIssuerThat(t, func(old *CoreServer) {
		aBootstrapWitness(t) // an owner identity is founded only with one
		owner = mintedOwnerOf(t, old, machineKindIndividual)
		c = meetsAContact(t, old)
	}, func(s *CoreServer) { withWitnessesStandingIn(s) })
	// An identity with an AI agent anchors its record.
	if err := s.assetHandler.Store.UpsertAsset(asset.Asset{ID: "one", DisplayName: "one", AssetType: "ai_agent"}); err != nil {
		t.Fatal(err)
	}
	writeRows(t, s, 2)
	return s, id, grant, owner, c
}

func eventsOf(t *testing.T, s *CoreServer, aid string) int {
	t.Helper()
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	return len(events)
}

// While a recovery may still be put back nothing is written in any other log than
// the identity's own, and background work writes in none, so the abandon is not
// refused for it and takes nothing away that somebody was told is kept.
func TestNoEntryOfAnotherLogIsWrittenWhileARecoveryMayBePutBack(t *testing.T) {
	s, id, grant, owner, c := aRecoveryBesideOtherLogs(t)
	own := s.thisIdentityAgentsIdentifier()
	hadOwn, hadOwner, hadContact := eventsOf(t, s, own), eventsOf(t, s, owner), eventsOf(t, s, c.RelationshipAID)

	w := asksFor(s, "/api/credential/issue", `{"claims":{"role":"engineer"},"schema_said":"EBdXt3gIXOf2BBWNHdSXCJnFJL5OuQPyM5K0neuniccM","holder_aid":"`+c.AID+`"}`)
	refusedWithItsCode(t, "a credential to a contact", w.Code, w.Body.Bytes())
	if _, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); !refusedForARecovery(err) {
		t.Errorf("an owner identity's log: %v", err)
	}
	if _, _, _, err := s.mintPairwise("signer"); !refusedForARecovery(err) {
		t.Errorf("an identifier made from bytes drawn now: %v", err)
	}
	if anchored, err := s.anchorRecord(); anchored || err != nil {
		t.Errorf("the record: %t %v", anchored, err)
	}
	if _, _, err := s.recordIdentity(); !refusedForARecovery(err) {
		t.Errorf("the record's own identity: %v", err)
	}
	if err := s.DataStore.UpdateCredentialStatus(grant, "revoked"); err != nil {
		t.Fatal(err)
	}
	s.recordRemovalsNotInTheLog()
	for aid, had := range map[string]int{own: hadOwn, owner: hadOwner, c.RelationshipAID: hadContact} {
		if n := eventsOf(t, s, aid); n != had {
			t.Errorf("the log of %s holds %d events, and held %d", aid, n, had)
		}
	}
	if w := abandons(t, s, id, local); w.Code != http.StatusOK {
		t.Errorf("not abandoned: %d %s", w.Code, w.Body)
	}
}

// Once its recovery rotation is made a recovery is not put back any more, and
// each of these logs is written again.
func TestEveryLogIsWrittenAgainOnceTheRecoveryIsFinished(t *testing.T) {
	s, _, grant, owner, c := aRecoveryBesideOtherLogs(t)
	// Removed on this device, and not in the log yet: it waits.
	if err := s.DataStore.UpdateCredentialStatus(grant, "revoked"); err != nil {
		t.Fatal(err)
	}
	withdrawn := func() bool {
		cred, err := s.DataStore.GetCredential(grant)
		if err != nil || cred == nil {
			t.Fatal(err)
		}
		return s.alreadyRevoked(cred.RegistrySAID, grant)
	}
	s.recordRemovalsNotInTheLog()
	if withdrawn() {
		t.Fatal("background work wrote the withdrawal while the recovery may be put back")
	}
	if w := activateAgain(t, s, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("not finished: %d %s", w.Code, w.Body)
	}
	s.tick()
	if !withdrawn() {
		t.Error("the withdrawal that waited is not written by the next tick")
	}
	if code, said := issuedTo(t, s, c.AID); code != http.StatusCreated || said == "" {
		t.Errorf("a credential to a contact: %d", code)
	}
	if ev, err := s.anchorInOwnerLog(owner, aMachine, 0, aMachine); err != nil || !ev.Written {
		t.Errorf("an owner identity's log: %v", err)
	}
	if _, _, _, err := s.mintPairwise("signer"); err != nil {
		t.Errorf("a drawn identifier: %v", err)
	}
	if latest, err := s.DataStore.GetLatestRecordAnchor(); err != nil || latest == nil {
		t.Errorf("the record is not anchored by that tick: %v", err)
	}
}

// What a person withdraws while the recovery may still be put back goes into the
// identity's own log at once. The recovery is then not abandoned any more, so
// nothing is held up in the other logs either.
func TestAWithdrawalByAPersonIsWrittenAtOnceAndHoldsNothingUp(t *testing.T) {
	s, id, grant, _, c := aRecoveryBesideOtherLogs(t)
	own := s.thisIdentityAgentsIdentifier()
	had := eventsOf(t, s, own)
	if w := asksFor(s, "/api/credentials/"+grant+"/revoke", ""); w.Code != http.StatusOK {
		t.Fatalf("withdrawing it: %d %s", w.Code, w.Body)
	}
	if n := eventsOf(t, s, own); n != had+1 {
		t.Errorf("the log holds %d events, and held %d", n, had)
	}
	if w := abandons(t, s, id, local); w.Code != http.StatusConflict {
		t.Errorf("abandoned after it: %d %s", w.Code, w.Body)
	}
	if code, said := issuedTo(t, s, c.AID); code != http.StatusCreated || said == "" {
		t.Errorf("a credential to a contact: %d", code)
	}
}

// An interaction asked for by the name of another log than the identity's own is
// refused before the engine holds it, whoever asks.
func TestAnInteractionInAnotherLogIsRefusedBeforeTheEngineHoldsIt(t *testing.T) {
	var c *store.ContactRecord
	s, _, _ := aRecoveryOfAnIssuerThat(t, func(old *CoreServer) {
		c = meetsAContact(t, old)
		if code, _ := issuedTo(t, old, c.AID); code != http.StatusCreated {
			t.Fatalf("a credential to a contact: %d", code)
		}
	})
	if err := s.loadContactLog(*c); err != nil {
		t.Fatal(err)
	}
	name, had := contactLogName(c.AID), eventsOf(t, s, c.RelationshipAID)
	if w := asksFor(s, "/api/interact", `{"name":"`+name+`","data":[{"d":"x"}]}`); w.Code != http.StatusBadRequest {
		t.Errorf("the route answers %d %s", w.Code, w.Body)
	}
	if _, err := s.interactAndKeep(name, []interface{}{map[string]string{"d": "x"}}, ""); !refusedForARecovery(err) {
		t.Errorf("asked past the route: %v", err)
	}
	kel, err := s.KeriDriver.GetKel(name)
	if err != nil || kel.EventCount != had || eventsOf(t, s, c.RelationshipAID) != had {
		t.Errorf("the engine holds %+v, and there were %d events (%v)", kel, had, err)
	}
}

// failsToSaveOnce is a store that fails to save the next event it is given.
type failsToSaveOnce struct {
	store.Store
	fails *bool
}

func (s failsToSaveOnce) SaveEvent(ev store.EventRecord) error {
	if *s.fails {
		*s.fails = false
		return errors.New("the disk is full")
	}
	return s.Store.SaveEvent(ev)
}

// Where the store cannot save an entry a request made, the request is answered as
// failed, and the engine does not hold the entry: the next one follows the last one
// kept, and no place is missing in the log.
func TestAnEntryTheStoreCannotSaveIsNotAnsweredAsMade(t *testing.T) {
	s := recordWorld(t)
	fails := false
	replaceStore(t, s, failsToSaveOnce{Store: s.DataStore, fails: &fails})
	aid := s.thisIdentityAgentsIdentifier()
	for path, body := range map[string]string{
		"/api/interact": `{"name":"` + aid + `","data":[{"d":"x"}]}`,
		"/api/credential/issue": `{"claims":{"role":"engineer"},"holder_aid":"Eholder",` +
			`"schema_said":"EBdXt3gIXOf2BBWNHdSXCJnFJL5OuQPyM5K0neuniccM"}`,
	} {
		had := eventsOf(t, s, aid)
		fails = true
		if w := asksFor(s, path, body); w.Code != http.StatusInternalServerError || fails {
			t.Errorf("%s answers %d %s where nothing was saved", path, w.Code, w.Body)
		}
		if w := asksFor(s, path, body); w.Code != http.StatusCreated {
			t.Errorf("%s asked again answers %d %s", path, w.Code, w.Body)
		}
		events, err := s.DataStore.GetEvents(aid)
		if err != nil || len(events) != had+1 {
			t.Fatalf("%s: the log holds %d events, and held %d (%v)", path, len(events), had, err)
		}
		for i, ev := range events {
			if ev.SequenceNumber != i {
				t.Errorf("%s: place %d holds event %d", path, i, ev.SequenceNumber)
			}
		}
	}
}

// asThePutBackLooks calls each as the look before a put-back reads the log: after
// it was read the first time, and before it is read with the guard held.
type asThePutBackLooks struct {
	store.Store
	each func(held bool)
}

func (r *asThePutBackLooks) GetEvents(aid string) ([]store.EventRecord, error) {
	pcs := make([]uintptr, 40)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(1, pcs)])
	looks, held := false, false
	for more := true; more; {
		var f runtime.Frame
		f, more = frames.Next()
		looks = looks || strings.Contains(f.Function, "refuseToPutBackWhatItDidNotWrite")
		held = held || strings.Contains(f.Function, "putBackAndEnd")
	}
	if looks && held {
		r.each(true)
	}
	events, err := r.Store.GetEvents(aid)
	if looks && !held {
		r.each(false)
	}
	return events, err
}

// An approval refused because a recovery is being put back is not in the engine
// either: where the put-back is then refused, the next entry follows the last one
// kept, no place is missing in the log, and the recovery finishes.
func TestAnApprovalRefusedForARecoveryLeavesNoPlaceMissing(t *testing.T) {
	s, id, grant := aRecoveryOfAnIssuer(t)
	aid := s.thisIdentityAgentsIdentifier()
	asked := map[bool]bool{}
	s.recoveryService().Store = &asThePutBackLooks{Store: s.DataStore, each: func(held bool) {
		if asked[held] {
			return
		}
		asked[held] = true
		if held {
			w := asksFor(s, "/api/assets", `{"display_name":"two","origin":"https://two.example","asset_type":"website","delegation_model":"delegated"}`)
			refusedWithItsCode(t, "an asset", w.Code, w.Body.Bytes())
			return
		}
		if w := asksFor(s, "/api/interact", `{"name":"`+aid+`","data":[{"d":"x"}]}`); w.Code != http.StatusCreated {
			t.Errorf("an entry just before: %d %s", w.Code, w.Body)
		}
	}}
	var cannot *recovery.ErrCannotAbandon
	if err := s.recoveryService().Abandon(id); !errors.As(err, &cannot) || !asked[true] || !asked[false] {
		t.Fatalf("abandoned: %v; asked %v", err, asked)
	}
	if w := asksFor(s, "/api/credentials/"+grant+"/revoke", ""); w.Code != http.StatusOK {
		t.Errorf("a withdrawal after it: %d %s", w.Code, w.Body)
	}
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	for i, ev := range events {
		if ev.SequenceNumber != i {
			t.Fatalf("place %d of the stored log holds event %d", i, ev.SequenceNumber)
		}
	}
	if w := activateAgain(t, s, sealTestMnemonic); w.Code != http.StatusOK {
		t.Errorf("the recovery does not finish: %d %s", w.Code, w.Body)
	}
}

// What another device signed is not taken up while a recovery is put back, and
// what waited for it still waits; and asked to sign for another device, this one
// signs nothing and answers the code.
func TestWhatWaitsForAnotherDeviceStillWaitsWhereItIsRefusedForARecovery(t *testing.T) {
	s, id, _ := aRecoveryOfAnIssuer(t)
	aid := s.thisIdentityAgentsIdentifier()
	p, err := s.KeriDriver.(drivers.PreparedIssuer).PrepareRegistryInception(aid)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := signEventBytes(p.IxnRaw, seed)
	if err != nil {
		t.Fatal(err)
	}
	row, _ := json.Marshal(pendingIssuance{Kind: signingKindRegistry, Spec: grantSpec{Issuer: aid}, Registry: p})
	if err := s.DataStore.SavePendingIssuance("waits", string(row)); err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString
	toSign, _ := json.Marshal(map[string]string{"payload_b64": b64(p.IxnRaw), "registry_b64": b64(p.VcpRaw)})
	had, asked := eventsOf(t, s, aid), false
	svc := s.recoveryService()
	hold := svc.HoldTheLists
	svc.HoldTheLists = func() func() {
		if !asked {
			asked = true
			if err := s.adoptOne(aid, p.IxnRaw, heldEvent{RawB64: b64(p.IxnRaw), Signature: sig}); !refusedForARecovery(err) {
				t.Errorf("taking it up: %v", err)
			}
			if _, waits := s.rowAsking(p.IxnRaw); !waits {
				t.Error("what asked for it waits no more")
			}
			w := asksFor(s, "/api/signing-requests/sign-for-another", string(toSign))
			refusedWithItsCode(t, "signing for another device", w.Code, w.Body.Bytes())
			if n := eventsOf(t, s, aid); n != had {
				t.Errorf("%d events, and there were %d", n, had)
			}
		}
		return hold()
	}
	if w := abandons(t, s, id, local); w.Code != http.StatusOK || !asked {
		t.Fatalf("not abandoned: %d %s; asked %t", w.Code, w.Body, asked)
	}
}

// whileARecoveryMayBePutBack has s hold what a recovery kept, whose session cannot
// be read, and returns what ends that.
func whileARecoveryMayBePutBack(t *testing.T, s *CoreServer) (ends func()) {
	t.Helper()
	session := filepath.Join(s.DataDir, "recovery_sessions", "one.json")
	before := filepath.Join(s.DataDir, "recovery_sessions", "one.before")
	if err := errors.Join(os.MkdirAll(session, 0o700), os.MkdirAll(before, 0o700),
		os.WriteFile(filepath.Join(before, "record.json"), []byte("{}"), 0o600)); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := errors.Join(os.Remove(filepath.Join(before, "record.json")), os.Remove(before), os.Remove(session)); err != nil {
			t.Fatal(err)
		}
	}
}

// An owner's invite signed by an identifier made for it is refused with the code
// while a recovery may still be put back, and none is stored: asked again
// afterwards, there is the one invite that was given out.
func TestARefusedOwnersInviteIsNotStored(t *testing.T) {
	o := aTwoOfThreeOrganisation(t)
	founder := o.theFoundingOwnerClaims(t)
	w, offer, code := o.aWaitingMachine(t)
	if _, err := boxExpectOwner(http.DefaultClient, w.m.srv.URL, code, founder.aid); err != nil {
		t.Fatal(err)
	}
	if err := w.m.DataStore.SaveProfile(store.ProfileData{OrgName: "Acme"}); err != nil {
		t.Fatal(err)
	}
	stored := func() int { return len(w.m.assetHandler.Store.ListEmployeeInvites()) }
	had := stored()
	ends := whileARecoveryMayBePutBack(t, w.m.CoreServer)
	status, _, body := o.sendTheReplace(t, w, offer, code, founder, nil)
	refusedWithItsCode(t, "a replacement through the owners", status, []byte(body))
	founding := httptest.NewRecorder()
	w.m.handleCreateSignerInvite(founding, httptest.NewRequest(http.MethodPost, "/api/signer/invites", nil))
	refusedWithItsCode(t, "an invite to found", founding.Code, founding.Body.Bytes())
	if n := stored(); n != had {
		t.Errorf("%d invites are stored though each was refused", n-had)
	}
	ends()
	founding = httptest.NewRecorder()
	w.m.handleCreateSignerInvite(founding, httptest.NewRequest(http.MethodPost, "/api/signer/invites", nil))
	if founding.Code != http.StatusOK || stored() != had+1 {
		t.Errorf("an invite to found afterwards: %d %s, %d stored", founding.Code, founding.Body, stored()-had)
	}
}
