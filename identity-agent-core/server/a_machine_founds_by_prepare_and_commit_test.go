package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/ownership"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// aClaim is a request to prepare signed as an owner's device signs it, and
// what it was built from, not yet sent.
type aClaim struct {
	req     prepareFoundingRequest
	offer   pairingBeginResponse
	attempt store.FoundingAttempt
}

// claimFor has owner take m's offer, tell m whom to expect, and sign a
// request to prepare. With separate, the founding names a fresh owner
// identity beside the claimer.
func claimFor(t *testing.T, owner *CoreServer, m *foundingMachine, code string, separate bool) aClaim {
	t.Helper()
	offer, err := boxPairingBegin(m.srv.Client(), m.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	claimer, _, err := owner.mintAMachineOwnerIdentity("claimer", machineKindIndividual)
	if err != nil {
		t.Fatal(err)
	}
	x := claimer
	if separate {
		if x, _, err = owner.mintAMachineOwnerIdentity("owner", machineKindIndividual); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := boxExpectOwner(m.srv.Client(), m.srv.URL, code, claimer); err != nil {
		t.Fatal(err)
	}
	a := store.FoundingAttempt{ExchangeID: offer.ExchangeID, MachineURL: m.srv.URL, ClaimerAID: claimer, OwnerAID: x}
	req, err := owner.signedPrepareRequest(&a, attemptParams{adoptRequest: adoptRequest{AdoptionCode: code}}, *offer)
	if err != nil {
		t.Fatal(err)
	}
	return aClaim{req: *req, offer: *offer, attempt: a}
}

// A device that cannot read its messaging keys asks for no founding: the
// machine would have an owner it cannot reach privately.
func TestNoFoundingIsAskedForWithoutTheOwnersMessagingKeys(t *testing.T) {
	aMachineThatMayFound(t)
	owner, m := adoptingOwner(t), aFoundingMachine(t)
	c := claimFor(t, owner, m, m.offeredFromItsScreen(t), false)
	if c.req.OwnerDID == nil || c.req.OwnerDID.AID != c.attempt.OwnerAID {
		t.Fatalf("the request names other keys than the owner's: %+v", c.req.OwnerDID)
	}
	if err := os.WriteFile(owner.didcommKeysPath(), []byte("not a key file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.signedPrepareRequest(&c.attempt, attemptParams{}, c.offer); err == nil {
		t.Fatal("a founding was asked for without the owner's messaging keys")
	}
}

// post sends body to path at m and returns the status and the answer.
func post(t *testing.T, m *foundingMachine, path string, body []byte) (int, []byte) {
	t.Helper()
	resp, err := m.srv.Client().Post(m.srv.URL+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

// prepared sends the claim's request to prepare and reads the answer.
func (c aClaim) prepare(t *testing.T, m *foundingMachine) (int, preparedFoundingResponse, string) {
	t.Helper()
	code, body := post(t, m, "/api/pairing/prepare", mustJSON(t, c.req))
	var got preparedFoundingResponse
	_ = json.Unmarshal(body, &got)
	return code, got, string(body)
}

// anchorAndCommit checks what was prepared, anchors it as the owner's device
// does, and presents the owner identity's log at commit.
func anchorAndCommit(t *testing.T, owner *CoreServer, m *foundingMachine, c aClaim, got preparedFoundingResponse) (int, string) {
	t.Helper()
	pf, err := ownership.CheckPreparedFounding([]byte(got.Prepared), ownership.Expected{
		Key: c.offer.PublicKey, OwnerKey: c.req.OwnerKey, OwnerNextDigest: c.req.OwnerNextDigest,
		OwnerNextPostQuantumDigest: c.req.OwnerNextPostQuantumDigest, Owner: c.attempt.OwnerAID, Witnesses: owner.foundingWitnessRule(attemptParams{adoptRequest: adoptRequest{AcceptNeverConfirmed: true}}),
	})
	if err != nil {
		t.Fatalf("the prepared founding does not pass the device's check: %v", err)
	}
	if _, err := owner.anchorInOwnerLog(c.attempt.OwnerAID, pf.Machine, 0, pf.Machine); err != nil {
		t.Fatal(err)
	}
	code, body := post(t, m, "/api/pairing/complete", mustJSON(t, commitFoundingRequest{
		ExchangeID: c.offer.ExchangeID, OwnerKEL: owner.kelToPresent(c.attempt.OwnerAID)}))
	return code, string(body)
}

// The honest case, end to end, through the real routes: the machine founds
// only once the owner identity's own log anchors the bytes it prepared, and
// both sides keep what proves it.
func TestAMachineFoundsOnlyOnAnAnchoredOwnerLog(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)

	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if rec.Code != http.StatusOK || a.State != store.AttemptFounded {
		t.Fatalf("an honest founding did not complete: %d %s", rec.Code, rec.Body.String())
	}
	founded, err := m.DataStore.GetIdentity()
	if err != nil || founded == nil || founded.AID != a.MachineAID {
		t.Fatalf("the machine founded %v, and the device checked %s", founded, a.MachineAID)
	}
	if len(founded.FoundingSalt) != backup.FoundingSaltSize || founded.DerivationIndex <= 0 {
		t.Fatal("the founded identity does not keep the salt and index its keys come from")
	}
	if _, err := m.identitySigningSeed(); err != nil {
		t.Fatalf("the machine cannot sign as what it founded: %v", err)
	}
	// The machine keeps the owner log it verified, and serves it beside its own.
	rec = httptest.NewRecorder()
	m.handleFoundingOwnerLogs(rec, httptest.NewRequest(http.MethodGet, "/api/pairing/owner-logs", nil))
	var served struct {
		OwnerLogs map[string][]map[string]interface{} `json:"owner_logs"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &served)
	if len(served.OwnerLogs[a.OwnerAID]) != 2 {
		t.Fatalf("the machine does not serve the owner log it founded on: %s", rec.Body.String())
	}
	// The exchange keeps only its identifier and its state.
	ex, err := m.DataStore.FoundingExchange(a.ExchangeID)
	if err != nil || ex.State != store.ExchangeCommitted || len(ex.Salt) != 0 || len(ex.Request) != 0 {
		t.Fatalf("the committed exchange kept more than it may: %+v %v", ex, err)
	}
	// Both logs show the machine owned.
	events, _ := m.DataStore.GetEvents(founded.AID)
	raw, _ := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	machineMsg, _ := drivers.SignedMessage(raw, []string{events[0].CesrSignature})
	ownerMsgs, _ := drivers.SignedMessagesFromRecords(owner.kelToPresent(a.OwnerAID))
	if got := ownership.Check(ownership.Log{Messages: [][]byte{machineMsg}}, ownership.Log{Messages: ownerMsgs},
		ownership.Options{}); !got.Owned() {
		t.Fatalf("the two logs do not show the machine owned: %s %s", got.Reason, got.Detail)
	}
	agents, _ := owner.DataStore.ListAdoptedAgents()
	if len(agents) != 1 || agents[0].SignsAsAID != founded.AID || agents[0].Standing == "" {
		t.Fatalf("the device did not record the machine with its standing: %+v", agents)
	}
	if sealed, err := m.sealedOwnerAuthority(); err != nil || sealed.AID != a.OwnerAID {
		t.Fatalf("the machine answers to %v, not the owner identity that anchored it", sealed)
	}
}

// Where whoever set the machine up was told which identity may claim it, the
// founding names a separate owner identity, which anchors; the claimer is
// named nowhere in what the machine publishes (ADR-038, decision 11). Such a
// machine can always reach a witness, so both histories are confirmed by one.
func TestAMachineSomebodyElseSetUpIsOwnedByASeparateOwnerIdentity(t *testing.T) {
	aMachineThatMayFound(t)
	wit := newStandInWitness(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, "provisioned-token", true)
	if !m.mustBeCorroborated() {
		t.Fatal("this machine is not one that refuses an unconfirmed history, so the test proves less")
	}
	for _, aid := range []string{c.attempt.ClaimerAID, c.attempt.OwnerAID} {
		wit.mu.Lock()
		wit.held[aid] = owner.kelToPresent(aid)
		wit.mu.Unlock()
		wit.receipts(t, aid)
	}
	status, got, body := c.prepare(t, m)
	if status != http.StatusOK {
		t.Fatalf("a provisioned prepare was refused: %d %s", status, body)
	}
	if strings.Contains(got.Prepared, c.attempt.ClaimerAID) {
		t.Fatal("the prepared inception names the identity the provider was told")
	}
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
		t.Fatalf("a provisioned commit was refused: %d %s", status, body)
	}
	if id, _, _ := owner.DataStore.MachineOwnerIdentity(c.attempt.ClaimerAID); id.AnchoredM != "" {
		t.Fatal("the claimer anchored the machine; the founding owner anchors it")
	}
	if sealed, err := m.sealedOwnerAuthority(); err != nil || sealed.AID != c.attempt.OwnerAID {
		t.Fatalf("the machine answers to %v, not the founding owner", sealed)
	}
}

// Where whoever set a machine up was told the claimer, the owner's device
// always names a fresh owner identity beside it, and accepts a founding only
// with witnesses it knows; a computer paired from its own screen may name none.
func TestTheDeviceNamesAFreshOwnerWhereAProviderWasToldTheClaimer(t *testing.T) {
	owner := adoptingOwner(t)
	claimer, _, err := owner.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	rec, a := adopt(t, owner, "http://127.0.0.1:1", "token", claimer)
	if rec.Code != http.StatusAccepted || a.ClaimerAID != claimer || a.OwnerAID == claimer || a.OwnerAID == "" {
		t.Fatalf("the device did not name a fresh owner beside the claimer: %d %s", rec.Code, rec.Body.String())
	}
	if rule := owner.foundingWitnessRule(attemptParams{adoptRequest: adoptRequest{OwnerAID: claimer}}); rule.NoneAllowed {
		t.Fatal("a founding with no witnesses would be accepted without the person choosing it")
	}
	if rule := owner.foundingWitnessRule(attemptParams{}); rule.NoneAllowed || rule.LeastThreshold != 1 {
		t.Fatal("a founding with no witnesses would be accepted without the person choosing it")
	}
	if rule := owner.foundingWitnessRule(attemptParams{adoptRequest: adoptRequest{AcceptNeverConfirmed: true}}); !rule.NoneAllowed {
		t.Fatal("the person's choice to accept a machine that can never be confirmed was not honoured")
	}
}

// Prepare adds nothing to any log, answers the same signed text with the same
// bytes, and refuses a different signed text for the same exchange.
func TestPrepareAddsNothingAndAnswersARepeatWithTheSameBytes(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)

	status, first, body := c.prepare(t, m)
	if status != http.StatusOK || first.Identifier == "" || first.ExpiresAt == "" {
		t.Fatalf("an honest prepare was refused: %d %s", status, body)
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatal("prepare founded an identity")
	}
	if events, _ := m.DataStore.GetEvents(first.Identifier); len(events) != 0 {
		t.Fatal("prepare added the inception to a log")
	}
	status, again, _ := c.prepare(t, m)
	if status != http.StatusOK || again != first {
		t.Fatalf("a repeated prepare was not answered with the same bytes: %d", status)
	}
	other := c
	other.req.OwnerAgentEndpoint = "http://elsewhere.example"
	text, _ := prepareFoundingText(other.req, c.offer, prepareFoundingRole)
	other.req.OwnerSignature, _ = owner.signAsOwnerIdentity(c.attempt.ClaimerAID, text)
	if status, _, body := other.prepare(t, m); status != http.StatusConflict {
		t.Fatalf("a different signed text for a prepared exchange was not refused: %d %s", status, body)
	}
}

// A request to prepare with a field outside the table, at any depth the table
// covers, or a key repeated anywhere, is refused; the claim token is checked
// before any of that, so a caller without it learns nothing of the rest.
func TestARequestToPrepareCarriesOnlyTheFieldsItSigns(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, true)
	honest := mustJSON(t, c.req)

	with := func(path []string, key string, v interface{}) []byte {
		var obj map[string]interface{}
		_ = json.Unmarshal(honest, &obj)
		at := obj
		for _, p := range path {
			at = at[p].(map[string]interface{})
		}
		at[key] = v
		return mustJSON(t, obj)
	}
	for name, body := range map[string][]byte{
		"a field of the founding before":    with(nil, "found_as_root", true),
		"a delegation":                      with(nil, "dip_event", map[string]string{"t": "dip"}),
		"a field inside the founding owner": with([]string{"founded_owner"}, "role", "claimer"),
		"a field inside the owner's keys":   with([]string{"owner_did"}, "extra", "x"),
		"a repeated key": bytes.Replace(honest, []byte(`"owner_aid":`),
			[]byte(`"owner_oobi":"x","owner_oobi":"y","owner_aid":`), 1),
	} {
		if status, out := post(t, m, "/api/pairing/prepare", body); status != http.StatusBadRequest {
			t.Errorf("%s was not refused: %d %s", name, status, out)
		}
	}
	var obj map[string]interface{}
	_ = json.Unmarshal(with(nil, "found_as_root", true), &obj)
	obj["adoption_code"] = "WRONG"
	if status, _ := post(t, m, "/api/pairing/prepare", mustJSON(t, obj)); status != http.StatusForbidden {
		t.Fatalf("a wrong claim token was not the first refusal: %d", status)
	}
	if id, _ := m.DataStore.LiveFoundingExchange(); id == nil || id.State != store.ExchangeOffered {
		t.Fatal("a refused request moved the exchange")
	}
}

// A prepare naming any exchange but the one offered is refused.
func TestAPrepareForAnotherExchangeIsRefused(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	c.req.ExchangeID = "another-exchange"
	text, _ := prepareFoundingText(c.req, c.offer, prepareFoundingRole)
	c.req.OwnerSignature, _ = owner.signAsOwnerIdentity(c.attempt.ClaimerAID, text)
	if status, _, body := c.prepare(t, m); status != http.StatusConflict {
		t.Fatalf("a prepare for another exchange was answered: %d %s", status, body)
	}
}

// A commit is refused unless the owner identity's own log anchors the exact
// bytes prepared, and the log is the one verified at prepare; the old request
// shape is told what to update.
func TestACommitNeedsTheOwnerLogToAnchorThePreparedBytes(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)

	if status, body := post(t, m, "/api/pairing/complete", mustJSON(t, map[string]interface{}{
		"found_as_root": true, "adoption_code": code, "owner_aid": c.attempt.ClaimerAID})); status != http.StatusBadRequest ||
		!strings.Contains(string(body), "update_needed") {
		t.Fatalf("the old founding request was not told to update: %d %s", status, body)
	}
	notAnchored := mustJSON(t, commitFoundingRequest{ExchangeID: c.offer.ExchangeID, OwnerKEL: owner.kelToPresent(c.attempt.OwnerAID)})
	if status, body := post(t, m, "/api/pairing/complete", notAnchored); status != http.StatusForbidden {
		t.Fatalf("a commit whose owner log anchors nothing founded: %d %s", status, body)
	}
	// Another identity of the same device anchors the same bytes: not the
	// owner the founding names, and not the log verified at prepare.
	other, _, _ := owner.mintAMachineOwnerIdentity("other", machineKindIndividual)
	if _, err := owner.anchorInOwnerLog(other, got.Identifier, 0, got.Identifier); err != nil {
		t.Fatal(err)
	}
	if status, body := post(t, m, "/api/pairing/complete", mustJSON(t, commitFoundingRequest{
		ExchangeID: c.offer.ExchangeID, OwnerKEL: owner.kelToPresent(other)})); status != http.StatusForbidden {
		t.Fatalf("another identity's anchor founded the machine: %d %s", status, body)
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatal("a refused commit founded an identity")
	}
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
		t.Fatalf("the honest commit was refused: %d %s", status, body)
	}
	// Asked again after it succeeded, it answers with the founded identity.
	if status, body := post(t, m, "/api/pairing/complete", notAnchored); status != http.StatusOK ||
		!strings.Contains(body2s(body), got.Identifier) {
		t.Fatalf("a repeated commit was not answered with the founded identity: %d %s", status, body)
	}
}

func body2s(b []byte) string { return string(b) }

// The answer about an exchange is signed with the offer's backup signing key
// for every state, unknown included, and a device reads nothing from an
// answer that is not.
func TestTheAnswerAboutAnExchangeIsSigned(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	ask := func(id string) (string, string) {
		a := store.FoundingAttempt{ExchangeID: id, MachineURL: m.srv.URL, Offer: string(mustJSON(t, c.offer))}
		st, ident, err := owner.askWhatBecameOfIt(&a, m.srv.Client())
		if err != nil {
			t.Fatalf("the answer about %s did not check: %v", id, err)
		}
		return st, ident
	}
	if st, _ := ask("never-offered"); st != "unknown" {
		t.Fatalf("an unknown exchange was answered %q", st)
	}
	if st, _ := ask(c.offer.ExchangeID); st != store.ExchangeOffered {
		t.Fatalf("an offered exchange was answered %q", st)
	}
	_, got, _ := c.prepare(t, m)
	if st, _ := ask(c.offer.ExchangeID); st != store.ExchangePrepared {
		t.Fatalf("a prepared exchange was answered %q", st)
	}
	anchorAndCommit(t, owner, m, c, got)
	if st, ident := ask(c.offer.ExchangeID); st != store.ExchangeCommitted || ident != got.Identifier {
		t.Fatalf("a committed exchange was answered %q %q", st, ident)
	}

	// A forged answer, and a replayed one, are read as no answer.
	text, _ := foundingStatusText(c.offer.ExchangeID, "", "", "n1", store.ExchangeExpired)
	forger := bytes.Repeat([]byte{9}, 32)
	forged, _ := login.SignString(string(text), forger)
	if _, _, err := checkTheStatusAnswer(c.offer.BackupSigningKey, c.offer.ExchangeID, "n1", string(text), forged); err == nil {
		t.Fatal("an answer signed by another key was believed")
	}
	if _, _, err := checkTheStatusAnswer(c.offer.BackupSigningKey, c.offer.ExchangeID, "n2", string(text), forged); err == nil {
		t.Fatal("an answer to another nonce was believed")
	}
}

// A prepared founding is cancelled only by the claimer whose key the machine
// accepted, and a cancelled founding is never committed.
func TestACancelledFoundingIsNeverCommitted(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)

	text, _ := cancelFoundingText(c.offer.Challenge, c.offer.ExchangeID, c.attempt.ClaimerAID)
	stranger, _ := login.SignString(string(text), bytes.Repeat([]byte{3}, 32))
	if status, _ := post(t, m, "/api/pairing/cancel", mustJSON(t, map[string]string{
		"exchange_id": c.offer.ExchangeID, "signature": stranger})); status != http.StatusForbidden {
		t.Fatalf("a stranger's cancellation was accepted: %d", status)
	}
	sig, _ := owner.signAsOwnerIdentity(c.attempt.ClaimerAID, text)
	if status, body := post(t, m, "/api/pairing/cancel", mustJSON(t, map[string]string{
		"exchange_id": c.offer.ExchangeID, "signature": sig})); status != http.StatusOK || !strings.Contains(string(body), "expired") {
		t.Fatalf("the claimer's cancellation was refused: %d %s", status, body)
	}
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusGone {
		t.Fatalf("a cancelled founding was committed: %d %s", status, body)
	}
	if id, _ := m.DataStore.GetIdentity(); id != nil {
		t.Fatal("a cancelled founding founded an identity")
	}
	if owner, told := expectedAdoptionTold(); !told || owner != c.attempt.ClaimerAID {
		t.Fatal("a cancelled founding left the machine untold (ADR-034 Amendment 2)")
	}
}

func expectedAdoptionTold() (string, bool) {
	_, owner, told := expectedAdoption()
	return owner, told
}

// A prepared founding past its expiry is ended, its salt and event erased,
// and never committed whatever the clock later reads.
func TestAFoundingPastItsExpiryIsNeverCommitted(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)
	itExpired(t, m, c.offer.ExchangeID)

	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusGone {
		t.Fatalf("an expired founding was committed: %d %s", status, body)
	}
	ex, _ := m.DataStore.FoundingExchange(c.offer.ExchangeID)
	if ex.State != store.ExchangeExpired || len(ex.Salt) != 0 || len(ex.PreparedEvent) != 0 || ex.DerivationIndex == 0 {
		t.Fatalf("the expired exchange was not erased as it must be: %+v", ex)
	}
	if status, _, _ := c.prepare(t, m); status != http.StatusGone {
		t.Fatalf("a prepare repeated after expiry was not answered as expired: %d", status)
	}
}

// itExpired moves a prepared exchange's expiry into the past, as a day
// passing would.
func itExpired(t *testing.T, m *foundingMachine, id string) {
	t.Helper()
	db := m.DataStore.(*store.SQLiteStore).DB()
	if _, err := db.Exec(`UPDATE founding_exchanges SET prepared_at = '2026-01-01T00:00:00Z',
		expires_at = '2026-01-02T00:00:00Z' WHERE exchange_id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// A machine restarted between prepare and commit keeps the founding it
// prepared, loads it only once it checks out, and commits it; a kept exchange
// that does not check out is ended as expired.
func TestAKeptFoundingIsLoadedAfterARestartOnlyIfItChecksOut(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)

	m.restart(t)
	if _, owner, told := expectedAdoption(); !told || owner != c.attempt.ClaimerAID {
		t.Fatal("a machine holding a prepared founding does not count as told after a restart")
	}
	if status, _, _ := c.prepare(t, m); status != http.StatusOK {
		t.Fatalf("the same prepare after a restart was not answered with the same event: %d", status)
	}
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
		t.Fatalf("the kept founding was not committed after a restart: %d %s", status, body)
	}

	// A kept exchange whose signed text is not the one its request builds.
	m2 := aFoundingMachine(t)
	code2 := m2.offeredFromItsScreen(t)
	c2 := claimFor(t, owner, m2, code2, false)
	c2.prepare(t, m2)
	db := m2.DataStore.(*store.SQLiteStore).DB()
	if _, err := db.Exec(`UPDATE founding_exchanges SET signed_text = 'tampered' WHERE exchange_id = ?`, c2.offer.ExchangeID); err != nil {
		t.Fatal(err)
	}
	m2.restart(t)
	if ex, _ := m2.DataStore.FoundingExchange(c2.offer.ExchangeID); ex.State != store.ExchangeExpired || len(ex.Salt) != 0 {
		t.Fatalf("a kept founding that does not check out was loaded: %+v", ex)
	}
}

// While a founding is under way the machine takes no backup and no export,
// whose copy of the store would outlive the erasure of its salt.
func TestAMachineBeingFoundedTakesNoBackup(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	if _, err := boxPairingBegin(m.srv.Client(), m.srv.URL); err != nil {
		t.Fatal(err)
	}
	svc := backup.NewService(m.DataDir, m.DataStore)
	if _, err := svc.Export("", "", t.TempDir()+"/a.iab", nil); !errors.Is(err, backup.ErrBeingFounded) {
		t.Fatalf("a machine being founded exported: %v", err)
	}
	rec := httptest.NewRecorder()
	m.handleBackupTrigger(rec, httptest.NewRequest(http.MethodPost, "/api/backup/trigger", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("a machine being founded took a backup: %d %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/backup/owners-copy", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
	m.handleBackupOwnersCopy(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("a machine being founded handed over an owner's copy: %d %s", rec.Code, rec.Body.String())
	}
}

// While a founding is prepared the provisioning routes say so: the offer
// reports it, the same expectation is answered as held, and another refused.
func TestTheProvisioningRoutesSayAFoundingIsPrepared(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	c.prepare(t, m)
	m.EndpointService = nil
	pairingOnce.Lock()
	pairingOnce.offer = &pairingOffer{AID: "EPAIRWISE"}
	pairingOnce.Unlock()
	rec := httptest.NewRecorder()
	m.handleProvisioningPairing(rec, httptest.NewRequest(http.MethodGet, "/api/provisioning/pairing", nil))
	if !strings.Contains(rec.Body.String(), `"founding":"prepared"`) {
		t.Fatalf("the offer does not say a founding is prepared: %s", rec.Body.String())
	}
	m.knowsItsAddress(t)
	if status, body := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": code, "owner_aid": c.attempt.ClaimerAID})); status != http.StatusOK || !strings.Contains(string(body), "already_held") {
		t.Fatalf("the same expectation was not answered as held: %d %s", status, body)
	}
	if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": code, "owner_aid": "EANOTHER"})); status != http.StatusConflict {
		t.Fatalf("another expectation was not refused: %d", status)
	}
}

// An owner identity signs an owner request only for a machine its own log
// anchors (ADR-087 decision 14).
func TestAnOwnerIdentitySignsOnlyForAMachineItAnchors(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	sign := func(ownerAID, target string) int {
		body := map[string]interface{}{"owner_aid": ownerAID, "method": "GET", "path": "/api/x",
			"body_b64": ""}
		if target != "-" {
			body["for"] = target
		}
		r, _ := ownerCall(t, owner, http.MethodPost, "/api/machines/owner/sign", mustJSON(t, body), owner.handleSignAsAMachineOwner)
		return r.Code
	}
	if code := sign(a.OwnerAID, "-"); code != http.StatusOK {
		t.Fatalf("the owner identity could not sign for the machine it anchors: %d", code)
	}
	// A machine named by an owner seal, and recorded, that the owner
	// identity's log does not anchor.
	named, _, _ := owner.mintAMachineOwnerIdentity("named", machineKindIndividual)
	if err := owner.DataStore.SaveAdoptedAgent(store.AdoptedAgent{AID: "ENAMED", SignsAsAID: "ENAMED", URL: "http://x",
		OwnerAID: named}); err != nil {
		t.Fatal(err)
	}
	if code := sign(named, "ENAMED"); code != http.StatusForbidden {
		t.Fatalf("an owner identity signed for a machine it does not anchor: %d", code)
	}
	if code := sign(named, "-"); code != http.StatusConflict {
		t.Fatalf("a machine named and not anchored was taken as the default target: %d", code)
	}
}

// A machine that already answers to an owner sealed some other way is not
// prepared for another, so no founding is left that can never be finished.
func TestAMachineThatAlreadyAnswersToAnOwnerIsNotPrepared(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	if err := m.SealOwnerAuthority(OwnerAuthority{AID: "EAlreadySealed", PublicKey: verkeyOf(bytes.Repeat([]byte{4}, 32))}); err != nil {
		t.Fatal(err)
	}
	c := claimFor(t, owner, m, code, false)
	if status, _, body := c.prepare(t, m); status != http.StatusConflict {
		t.Fatalf("a machine with an owner already sealed was prepared: %d %s", status, body)
	}
}

// While a founding is under way, nothing else makes, restores or seals an
// identity or an owner here, and a commit never overwrites another identity.
func TestNothingElseFoundsAMachineWhileItIsBeingFounded(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)

	for name, call := range map[string]func(http.ResponseWriter, *http.Request){
		"inception": m.handleInception,
		"restore":   m.handleRestoreIdentity, "prepare an event": m.handlePrepareEvent,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{}`))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
		call(rec, req)
		if rec.Code != http.StatusConflict {
			t.Errorf("%s was answered %d while the machine is being founded", name, rec.Code)
		}
	}
	if err := store.RecordAFixtureIdentity(m.DataStore, store.IdentityState{AID: "EOther"}); !errors.Is(err, store.ErrBeingFounded) {
		t.Fatalf("the store saved another identity during a founding: %v", err)
	}
	if err := m.SealOwnerAuthority(OwnerAuthority{AID: "EOther", PublicKey: verkeyOf(bytes.Repeat([]byte{4}, 32))}); err == nil {
		t.Fatal("an owner was sealed during a founding by something other than its commit")
	}
	// An identity that got in anyway, written beneath every route.
	db := m.DataStore.(*store.SQLiteStore).DB()
	if _, err := db.Exec(`INSERT INTO identity (rowid, aid, public_key, next_key_digest, created, event_count)
		VALUES (1, 'EOther', 'DK', '', '', 1)`); err != nil {
		t.Fatal(err)
	}
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusConflict {
		t.Fatalf("a commit overwrote another identity: %d %s", status, body)
	}
	if id, _ := m.DataStore.GetIdentity(); id == nil || id.AID != "EOther" {
		t.Fatal("the other identity was replaced")
	}
}

// A repeated prepare is answered with the prepared event only when it is the
// same request, signatures included.
func TestARepeatedPrepareMustBeTheSameRequest(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	if status, _, body := c.prepare(t, m); status != http.StatusOK {
		t.Fatalf("%d %s", status, body)
	}
	forged := c
	forged.req.OwnerSignature = "garbage"
	if status, _, _ := forged.prepare(t, m); status != http.StatusConflict {
		t.Fatalf("a repeat with another signature was answered: %d", status)
	}
}

// A request that is not valid UTF-8 is refused, never read with replacements.
func TestARequestToPrepareThatIsNotUTF8IsRefused(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	body := bytes.Replace(mustJSON(t, c.req), []byte(c.req.OwnerAgentEndpoint), []byte("http://x\xff"), 1)
	if c.req.OwnerAgentEndpoint == "" {
		body = bytes.Replace(mustJSON(t, c.req), []byte(`"exchange_id":"`), []byte("\"owner_oobi\":\"\xff\",\"exchange_id\":\""), 1)
	}
	if status, out := post(t, m, "/api/pairing/prepare", body); status != http.StatusBadRequest {
		t.Fatalf("a request that is not UTF-8 was answered %d %s", status, out)
	}
}

// A computer that may not found an identity is refused at begin, before a
// root seed is made or a derivation index is spent.
func TestBeginAsksWhetherThisComputerMayFoundFirst(t *testing.T) {
	m := aFoundingMachine(t)
	restore := secureenclave.UseFoundingVerdict(func() foundingVerdict {
		return foundingVerdict{Permitted: false, Platform: "macos", Why: cannotProveItsSoftware, Instead: actForOneInstead}
	})
	t.Cleanup(restore)
	if _, err := os.Stat(filepath.Join(m.DataDir, "secureenclave", "root_seed.key")); err == nil {
		t.Skip("the fixture made a root seed already, so this proves nothing about begin")
	}
	if status, body := post(t, m, "/api/pairing/begin", []byte("{}")); status != http.StatusForbidden {
		t.Fatalf("a computer that may not found was offered: %d %s", status, body)
	}
	if _, err := os.Stat(filepath.Join(m.DataDir, "secureenclave", "root_seed.key")); err == nil {
		t.Fatal("begin made a root seed on a computer that may not found")
	}
	if _, err := m.DataStore.LiveFoundingExchange(); !errors.Is(err, store.ErrNoSuchExchange) {
		t.Fatal("begin kept an exchange on a computer that may not found")
	}
	if idx, _ := m.DataStore.AllocateNextRelationshipIndex("delegated-identity"); idx != 3000001 {
		t.Fatalf("begin spent a derivation index (the next is %d)", idx)
	}
}

// A kept founding that could not be checked after a restart (here the engine
// could not verify a key log yet) is kept, not committed, and checked again;
// a passing fault never ends a founding the owner may have anchored.
func TestAKeptFoundingThatCouldNotBeCheckedIsKeptAndCheckedAgain(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)
	t.Cleanup(func() {
		foundingMu.Lock()
		foundingUnchecked = ""
		foundingMu.Unlock()
	})

	m.restart(t)
	engine := m.KeriDriver
	resetExpectedClaimForTest()
	m.KeriDriver = nil
	foundingMu.Lock()
	m.takeUpTheKeptExchange()
	foundingMu.Unlock()
	if ex, _ := m.DataStore.FoundingExchange(c.offer.ExchangeID); ex.State != store.ExchangePrepared || len(ex.Salt) == 0 {
		t.Fatalf("a founding that could not be checked was ended: %+v", ex.State)
	}
	m.KeriDriver = engine
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusServiceUnavailable {
		t.Fatalf("a founding not checked again was committed: %d %s", status, body)
	}
	foundingMu.Lock()
	m.takeUpTheKeptExchange()
	unchecked := foundingUnchecked
	foundingMu.Unlock()
	if unchecked != "" {
		t.Fatal("the founding was not checked again once it could be")
	}
	if status, body := post(t, m, "/api/pairing/complete", mustJSON(t, commitFoundingRequest{
		ExchangeID: c.offer.ExchangeID, OwnerKEL: owner.kelToPresent(c.attempt.OwnerAID)})); status != http.StatusOK {
		t.Fatalf("the founding checked again was not committed: %d %s", status, body)
	}
}

// A founding that expires or is cancelled leaves the machine told as it was
// before prepare (ADR-034 Amendment 2): a stranger's expectation is refused,
// and the same claimer begins and prepares again with the same token. A
// restart still leaves it untold.
func TestAFoundingThatEndsLeavesTheMachineToldAsItWas(t *testing.T) {
	for _, how := range []string{"expired", "cancelled"} {
		t.Run(how, func(t *testing.T) {
			aMachineThatMayFound(t)
			m := aFoundingMachine(t)
			owner := adoptingOwner(t)
			code := m.offeredFromItsScreen(t)
			c := claimFor(t, owner, m, code, false)
			c.prepare(t, m)
			if how == "expired" {
				itExpired(t, m, c.offer.ExchangeID)
				post(t, m, "/api/pairing/begin", []byte("{}"))
			} else {
				text, _ := cancelFoundingText(c.offer.Challenge, c.offer.ExchangeID, c.attempt.ClaimerAID)
				sig, _ := owner.signAsOwnerIdentity(c.attempt.ClaimerAID, text)
				post(t, m, "/api/pairing/cancel", mustJSON(t, map[string]string{"exchange_id": c.offer.ExchangeID, "signature": sig}))
			}
			if ex, _ := m.DataStore.FoundingExchange(c.offer.ExchangeID); ex.State != store.ExchangeExpired {
				t.Fatalf("the founding did not end: %s", ex.State)
			}
			stranger := adoptingOwner(t)
			theirs, _, _ := stranger.mintAMachineOwnerIdentity("stranger", machineKindIndividual)
			if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
				"claim_token": code, "owner_aid": theirs})); status != http.StatusConflict {
				t.Fatalf("a stranger told the machine whom to expect after the founding %s: %d", how, status)
			}
			// The same claimer begins and prepares again.
			offer, err := boxPairingBegin(m.srv.Client(), m.srv.URL)
			if err != nil || offer.ExchangeID == c.offer.ExchangeID {
				t.Fatalf("no new offer: %v", err)
			}
			a := store.FoundingAttempt{ExchangeID: offer.ExchangeID, MachineURL: m.srv.URL,
				ClaimerAID: c.attempt.ClaimerAID, OwnerAID: c.attempt.OwnerAID}
			req, err := owner.signedPrepareRequest(&a, attemptParams{adoptRequest: adoptRequest{AdoptionCode: code}}, *offer)
			if err != nil {
				t.Fatal(err)
			}
			if status, _, body := (aClaim{req: *req, offer: *offer, attempt: a}).prepare(t, m); status != http.StatusOK {
				t.Fatalf("the same claimer could not prepare again: %d %s", status, body)
			}
			m.restart(t)
			// The new exchange is prepared and reloaded, so the machine is
			// told again from it; ended, a restart leaves it untold.
			if _, err := m.DataStore.EndFoundingExchange(offer.ExchangeID); err != nil {
				t.Fatal(err)
			}
			resetExpectedClaimForTest()
			if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
				"claim_token": "their-token", "owner_aid": theirs})); status != http.StatusOK {
				t.Fatalf("a restarted machine whose founding ended was not untold: %d", status)
			}
		})
	}
}

// The person at a computer that showed a code releases what a scan of it told
// the computer, even with no founding under way and the code lapsed; never
// what whoever set a machine up told it, and never from elsewhere (ADR-034
// Amendment 2).
func TestTheScreenReleasesAScannerWithNoFoundingUnderWay(t *testing.T) {
	aMachineThatMayFound(t)
	cancelHere := func(m *foundingMachine, local bool) int {
		req := httptest.NewRequest(http.MethodPost, "/api/pairing/cancel-on-this-computer", nil)
		if local {
			req.RemoteAddr = "127.0.0.1:54321"
			req.Header.Set(LocalOwnerSecretHeader, testOwnerSecret)
		} else {
			req.RemoteAddr = "203.0.113.9:4444"
		}
		rec := httptest.NewRecorder()
		m.handleCancelFoundingHere(rec, req)
		return rec.Code
	}
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": code, "owner_aid": "EAScannerThatIsNotWantedHere0000000000000000"})); status != http.StatusOK {
		t.Fatal(status)
	}
	clearLocalPairingOffer() // the code lapses
	if status := cancelHere(m, false); status != http.StatusForbidden {
		t.Fatalf("a caller elsewhere released the scan: %d", status)
	}
	if status := cancelHere(m, true); status != http.StatusOK {
		t.Fatalf("the person at the screen could not release the scan: %d", status)
	}
	if _, told := expectedAdoptionTold(); told {
		t.Fatal("the scan is still held")
	}

	rented := aFoundingMachine(t)
	if err := SetExpectedClaim("provider-token", "EWhomTheProviderNamed000000000000000000000000"); err != nil {
		t.Fatal(err)
	}
	if status := cancelHere(rented, true); status != http.StatusForbidden {
		t.Fatalf("what whoever set the machine up told it was released from its screen: %d", status)
	}
	if _, told := expectedAdoptionTold(); !told {
		t.Fatal("the provider's expectation was released")
	}
}
