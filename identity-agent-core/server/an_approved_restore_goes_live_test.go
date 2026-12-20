package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/store"
)

// settledLive waits for a restore that goes live to end.
func (w *aCheckWorld) settledLive(t *testing.T, id string) (string, string) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if state, code := w.status(t, id); state != restoreStateOpening && state != restoreStateRestoring && state != restoreStateAwaitingOwners {
			return state, code
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the restore did not settle")
	return "", ""
}

// atEveryAskInterval runs restore, each time in a world of its own, with the
// owner's device asking the outcome of a restore it approved at the interval
// the world asks at, at a second, and at the interval it asks at in use
// (restoreOutcomeAsk), which it then signs the restore's recovery rotation at.
func atEveryAskInterval(t *testing.T, restore func(*testing.T, *aCheckWorld)) {
	inUse := restoreOutcomeAsk.get()
	for _, ask := range []time.Duration{0, time.Second, inUse} {
		name := "as the world asks"
		if ask != 0 {
			name = "asked every " + ask.String()
		}
		t.Run(name, func(t *testing.T) {
			w := aCheckOfABackup(t)
			if ask != 0 {
				setFor(t, restoreOutcomeAsk, ask)
			}
			restore(t, w)
		})
	}
}

// settledLivePromptly is settledLive for a restore whose owner's device signs
// its recovery rotation when it next asks the outcome: it must end within a
// few of those asks, never after a witness's minute of refusals (the per-caller
// limit every witness keeps), which a pass on the witnesses' retry clock while
// the owner signs would spend.
func (w *aCheckWorld) settledLivePromptly(t *testing.T, id string) (string, string) {
	t.Helper()
	began := time.Now()
	state, code := w.settledLive(t, id)
	if took, most := time.Since(began), 3*restoreOutcomeAsk.get()+15*time.Second; took > most {
		t.Fatalf("the restore took %s to end %s, more than %s", took.Round(time.Second), state, most)
	}
	return state, code
}

// An owner restores an Identity Agent whose machine is lost onto a fresh
// machine, through the real routes: the machine checks everything a check run
// checks, restores the identity, makes the recovery rotation from the tip the
// owner approved, waits for its witness's receipt, and answers live; the
// owner's device finds the identity's key proved at the new address and moves
// its record there. The identity is the same, signing with keys its restored
// seed derives through its founding salt.
//
// The owner's device signs the recovery rotation when it next asks the
// outcome, so this runs at every interval it asks at, the one it asks at in
// use included (atEveryAskInterval).
func TestAnOwnerRestoresAnIdentityOntoAFreshMachine(t *testing.T) {
	atEveryAskInterval(t, anOwnerRestoresAnIdentityOntoAFreshMachine)
}

func anOwnerRestoresAnIdentityOntoAFreshMachine(t *testing.T, w *aCheckWorld) {
	w.founded.srv.Close() // the old machine is lost
	if code := w.told(t, store.ExchangeKindRestoreIdentity); code != http.StatusOK {
		t.Fatalf("expect: %d", code)
	}
	code, id := w.begun(t)
	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("the device refused the restore: %d %v", st, consent)
	}
	if consent["purpose"] != restoreRoleRestore {
		t.Fatalf("the consent does not say this is a restore that goes live: %v", consent)
	}
	if st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/approve",
		jsonOf(map[string]string{"look_id": consent["look_id"].(string)}))); st != http.StatusAccepted {
		t.Fatalf("approve: %d %v", st, out)
	}
	if state, c := w.settledLivePromptly(t, id); state != restoreStateLive {
		t.Fatalf("the restore ended %s (%s)", state, c)
	}
	if got := w.fresh.thisIdentityAgentsIdentifier(); got != w.aid {
		t.Fatalf("the fresh machine holds %q, want %q", got, w.aid)
	}
	signsThroughItsSalt(t, w.fresh)
	rotatedOnceByTheRestore(t, w.machine, w.fresh)
	if held := w.wit.holds(t, w.aid); len(held) != 2 {
		t.Fatalf("the witness holds %d events, want the inception and the recovery rotation", len(held))
	}

	st, out := callRestore(t, w.owner.buildRouter(), local("POST", "/api/restore/device/outcome", jsonOf(map[string]string{"exchange_id": id})))
	if st != http.StatusOK || out["state"] != restoreStateLive {
		t.Fatalf("the device was not told the identity is live: %d %v", st, out)
	}
	if got := w.owner.recordedAddressOf(w.aid); got != w.freshSrv.URL {
		t.Fatalf("the device's record of the identity is at %q, want %q", got, w.freshSrv.URL)
	}
}

// The device refuses a restore while the identity still answers at the
// address it holds for it.
func TestTheDeviceRefusesARestoreWhileTheIdentityStillAnswers(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, _ := w.begun(t)
	if st, out := w.looked(t, code); st != http.StatusUnprocessableEntity || out["code"] != "still_running" {
		t.Fatalf("a restore while the identity still answers: %d %v", st, out)
	}
}

// While a restore is going live the machine proves no key as the identity,
// and answers nothing but the restore's own routes.
func TestNothingIsProvedAsTheIdentityWhileItIsRestored(t *testing.T) {
	w := aCheckOfABackup(t)
	w.told(t, store.ExchangeKindRestoreIdentity)
	_, id := w.begun(t)
	if err := w.fresh.DataStore.MoveExchange(id, store.ExchangeOffered, restoreStateRestoring); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	w.fresh.buildRouter().ServeHTTP(rec, httptest.NewRequest("GET", "/api/identity/proof?aid="+w.aid+"&origin=https://x.example&challenge=c", strings.NewReader("")))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a key was proved while the identity is being restored: %d %s", rec.Code, rec.Body)
	}
	// Nothing else answers as the identity either, whoever asks; the
	// restore's own routes do.
	for _, r := range []*http.Request{
		local("GET", "/api/identity", ""),
		local("POST", "/api/backup/trigger", "{}"),
		local("GET", "/api/contacts", ""),
		httptest.NewRequest("POST", "/didcomm", strings.NewReader("{}")),
		httptest.NewRequest("GET", "/.well-known/did.json", nil),
	} {
		rec := httptest.NewRecorder()
		w.fresh.buildRouter().ServeHTTP(rec, r)
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s answered %d while the identity is being restored", r.Method, r.URL.Path, rec.Code)
		}
	}
	if state, _ := w.status(t, id); state == "" {
		t.Fatal("the restore's own status route did not answer")
	}
}

// Two-party checks, through the real routes. A stranger's device that holds no
// owner identity of this identity reads the code and is refused before it
// releases anything. A machine whose setter named a stranger's owner identity
// as the one to expect takes that stranger's correctly signed approval only
// as far as opening the key: the stranger cannot open the identity's backup,
// so the restore is refused and the machine holds nothing.
func TestAStrangerNamingSomebodyElsesIdentityIsRefused(t *testing.T) {
	w := aCheckOfABackup(t)
	w.founded.srv.Close()
	stranger, _ := ownerFromThePhrase(t)
	stranger.localOwnerSecret = testOwnerSecret
	acceptsThatBox(stranger)
	stranger.MinimumTCB = w.owner.MinimumTCB

	// A stranger's device reads the owner's code.
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	st, out := callRestore(t, stranger.buildRouter(), local("POST", "/api/restore/device/look", jsonOf(map[string]string{"code": code})))
	if st != http.StatusUnprocessableEntity || out["code"] != "not_an_owner" {
		t.Fatalf("a stranger's device: %d %v", st, out)
	}
	callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/cancel",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "exchange_id": id}))))
	resetExpectedClaimForTest()

	// A machine told to expect the stranger's owner identity.
	xs, _, err := stranger.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": xs,
			"expect": store.ExchangeKindRestoreIdentity, "identifier": w.aid, "origin": w.freshSrv.URL}))))
	_, id = w.begun(t)
	nonce := randomB64url()
	offer, err := fetchRestoreOffer(w.freshSrv.URL, id, nonce)
	if err != nil {
		t.Fatal(err)
	}
	header, _, rerr := judgeTheOffer(*offer, time.Now())
	if rerr != nil {
		t.Fatal(rerr)
	}
	m := header.Manifest()
	x, _, _ := stranger.DataStore.MachineOwnerIdentity(xs)
	look := &restoreLook{url: w.freshSrv.URL, offer: *offer, manifest: m, owner: x,
		contentKey: make([]byte, 32), witnessed: backupPlace(m.KelSN, m.KelSAID)}
	look.offer.nonce = nonce
	body, err := stranger.sealAndSign(look)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("the stranger's correctly signed approval was not even checked: %d %v", st, out)
	}
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != "content_key_mismatch" {
		t.Fatalf("the stranger's restore ended %s (%s)", state, c)
	}
	if id, _ := w.fresh.DataStore.GetIdentity(); id != nil {
		t.Fatal("a stranger's approval left an identity on the machine")
	}
}

func backupPlace(sn, said string) backup.KeyLogPlace { return backup.KeyLogPlace{SN: sn, SAID: said} }

// A stranger who somehow holds the backup's content key is still not its
// owner. The machine was told to expect the stranger's owner identity, the
// stranger seals the real content key and signs, so the machine opens the
// backup; it then reads the identity's key log, which names another owner, and
// refuses not_owned, holding nothing (ADR-034 Amendment 3 item 2).
func TestAStrangerHoldingTheContentKeyIsStillNotTheOwner(t *testing.T) {
	anApprovalByANonOwnerRestoresNothing(t, aCheckOfABackup(t))
}

// An organisation whose owners must act together is no different: an
// identity its log does not name, approving its restore, is refused
// not_owned, and opens no ceremony.
func TestANonOwnersApprovalOfATwoOfThreeOrganisationRestoresNothing(t *testing.T) {
	w, _ := aTwoOfThreeBackup(t)
	anApprovalByANonOwnerRestoresNothing(t, w)
	ceremonyMu.Lock()
	c, _ := w.fresh.loadCeremony()
	ceremonyMu.Unlock()
	if c != nil && c.Restore != nil {
		t.Fatalf("a non-owner's approval opened a ceremony: %+v", c)
	}
}

// anApprovalByANonOwnerRestoresNothing has an identity that is not an owner
// of w's identity, holding the backup's content key, approve its restore,
// and fails unless the restore ends refused not_owned with nothing held.
func anApprovalByANonOwnerRestoresNothing(t *testing.T, w *aCheckWorld) {
	t.Helper()
	w.founded.srv.Close()
	stranger, _ := ownerFromThePhrase(t)
	stranger.localOwnerSecret = testOwnerSecret
	acceptsThatBox(stranger)
	stranger.MinimumTCB = w.owner.MinimumTCB

	// The real owner's device opens the content key, and the exchange is
	// cancelled before anything is approved.
	w.told(t, store.ExchangeKindRestoreIdentity)
	code, id := w.begun(t)
	st, consent := w.looked(t, code)
	if st != http.StatusOK {
		t.Fatalf("the owner's device: %d %v", st, consent)
	}
	held, ok := w.owner.restoreLooks().Load(consent["look_id"].(string))
	if !ok {
		t.Fatal("the owner's device kept no look")
	}
	contentKey := append([]byte(nil), held.(*restoreLook).contentKey...)
	callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/restore/cancel",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "exchange_id": id}))))
	resetExpectedClaimForTest()

	xs, _, err := stranger.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	callRestore(t, w.fresh.buildRouter(), httptest.NewRequest("POST", "/api/provisioning/expect",
		strings.NewReader(jsonOf(map[string]string{"claim_token": "tok-check", "owner_aid": xs,
			"expect": store.ExchangeKindRestoreIdentity, "identifier": w.aid, "origin": w.freshSrv.URL}))))
	_, id = w.begun(t)
	nonce := randomB64url()
	offer, err := fetchRestoreOffer(w.freshSrv.URL, id, nonce)
	if err != nil {
		t.Fatal(err)
	}
	header, _, rerr := judgeTheOffer(*offer, time.Now())
	if rerr != nil {
		t.Fatal(rerr)
	}
	m := header.Manifest()
	x, _, _ := stranger.DataStore.MachineOwnerIdentity(xs)
	look := &restoreLook{url: w.freshSrv.URL, offer: *offer, manifest: m, owner: x,
		contentKey: contentKey, witnessed: backupPlace(m.KelSN, m.KelSAID)}
	look.offer.nonce = nonce
	body, err := stranger.sealAndSign(look)
	if err != nil {
		t.Fatal(err)
	}
	if st, out := w.approve(t, body); st != http.StatusAccepted {
		t.Fatalf("the stranger's approval was not even checked: %d %v", st, out)
	}
	if state, c := w.settledLive(t, id); state != restoreStateRefused || c != "not_owned" {
		t.Fatalf("the stranger's restore ended %s (%s), want refused not_owned", state, c)
	}
	if id, _ := w.fresh.DataStore.GetIdentity(); id != nil {
		t.Fatal("a stranger's approval left an identity on the machine")
	}
}
