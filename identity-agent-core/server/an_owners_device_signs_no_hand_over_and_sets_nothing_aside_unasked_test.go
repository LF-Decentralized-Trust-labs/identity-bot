package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"identity-agent-core/drivers"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// An owner's device refuses a rotation that lists no key for the machine,
// whatever its person agreed to and whichever route asks, until a
// handed-over organisation can rotate again through its owners' devices
// (ADR-087 Amendment 6, rule 6 and "Limits"). The organisation's machine
// refusing to start a hand-over is no guard against that machine. Fails
// with the refusal switched off: through a ceremony the device signs a
// hand-over its person agreed to only as "threshold 1, nobody added or
// removed", and a restore refuses it with no code of its own.
func TestRule06AnOwnersDeviceSignsNoHandOver(t *testing.T) {
	o := aFoundedOrganisation(t)
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	handOver := aChange{keys: []string{founder1}, kt: `"1"`, next: o.founderPair(t, 2), nt: `["1","1"]`,
		owners: []string{o.a.OwnerAID}}

	// Through a ceremony.
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, handOver)
	if a := askTheDevice(t, r, "tok", raw, 1); a.code != http.StatusConflict || len(a.sig) != 0 ||
		a.refusal != refusedAsAHandOverNotSignedYet {
		t.Errorf("a hand-over was answered %d %q (code %q), want 409 %s", a.code, a.body, a.refusal, refusedAsAHandOverNotSignedYet)
	}

	// Through a restore.
	events, kel, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
	if err != nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(o.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	key, _, err := theOwnersKeyForTheRotation(raw, root, o.a.MachineAID, o.a.OwnerAID, events, kel, newest)
	if err == nil {
		zero(key)
		t.Fatal("the founding owner's device signed a hand-over as a restore's rotation")
	}
	var refused *restoreRefusal
	if !errors.As(err, &refused) || refused.Code != refusedAsAHandOverNotSignedYet {
		t.Errorf("a restore's hand-over was refused with %v, want %s", err, refusedAsAHandOverNotSignedYet)
	}

	// The same change with the machine's key listed is still signed.
	keeps := handOver
	keeps.keys, keeps.kt = []string{o.theMachinesKey(t), founder1}, `["1","0"]`
	if a := askTheDevice(t, r, "tok", o.aRotation(t, keeps), 1); a.code != http.StatusOK {
		t.Errorf("a rotation that keeps the machine's key was answered %d %q", a.code, a.body)
	}
}

// anInteractionWitnessed has the organisation's machine anchor something in
// an interaction, a revocation say, and its witnesses take it.
func (o *anOrganisation) anInteractionWitnessed(t *testing.T) {
	t.Helper()
	aid := o.a.MachineAID
	rec := httptest.NewRecorder()
	o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+aid+`","data":[{"d":"`+aid+`"}]}`)))
	if rec.Code >= 300 {
		t.Fatalf("the machine could not sign an interaction: %d %s", rec.Code, rec.Body)
	}
	o.m.witnessOwnLog()
}

// askOnceWitnessed is askTheDevice, asked again while the witnesses are still
// taking the log: a device answers 503 until they hold all of it.
func askOnceWitnessed(t *testing.T, r http.Handler, raw []byte) aDevicesAnswer {
	t.Helper()
	var a aDevicesAnswer
	eventually(t, "the witnesses hold the organisation's log", func() bool {
		a = askTheDevice(t, r, "tok", raw, 1)
		return a.code != http.StatusServiceUnavailable
	})
	return a
}

// An owner's device signs a rotation that sets aside the interactions after
// the newest establishment event only for a replacement or a restore,
// which names a new key for the machine. A change that keeps the machine's key
// in force is signed at the end of the witnessed log and nowhere else, so the
// machine cannot use an ordinary ceremony to set aside what it anchored
// (ADR-087 Amendment 6, rule 10). Fails with the refusal switched off: the
// device signs the rotation that sets the interaction aside.
func TestRule10OnlyANewMachineKeySetsInteractionsAside(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.anInteractionWitnessed(t)
	aid := o.a.MachineAID
	events, _ := o.m.DataStore.GetEvents(aid)
	if len(events) != 2 {
		t.Fatalf("want the inception and an interaction, have %d events", len(events))
	}
	firstRaw, _ := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	first, _ := keri.ParseEvent(firstRaw)
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	seal, _ := drivers.OwnerSeal(o.a.OwnerAID)
	toad := 1
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: aid, Keys: []string{o.theMachinesKey(t), founder1},
		PriorSAID: first.SAID, SN: 1, NextDigests: o.founderPair(t, 2), Isith: json.RawMessage(`["1","0"]`),
		Nsith: json.RawMessage(`["1","1"]`), PriorWitnesses: first.Witnesses, Toad: &toad, Data: []json.RawMessage{seal}})
	if err != nil {
		t.Fatal(err)
	}
	r := o.theFoundersDevice(t, "tok")
	if a := askOnceWitnessed(t, r, raw); a.code != http.StatusConflict || len(a.sig) != 0 ||
		a.refusal != refusedAsInteractionsSupersededByTheSameMachine {
		t.Errorf("a rotation keeping the machine's key and setting an interaction aside was answered %d %q (code %q)", a.code, a.body, a.refusal)
	}
	// The same change at the end of the witnessed log is signed.
	end := o.aRotation(t, aChange{keys: []string{o.theMachinesKey(t), founder1}, kt: `["1","0"]`,
		next: o.founderPair(t, 2), nt: `["1","1"]`, owners: []string{o.a.OwnerAID}})
	if a := askOnceWitnessed(t, r, end); a.code != http.StatusOK {
		t.Errorf("the same change at the end of the log was answered %d %q", a.code, a.body)
	}
}

// A routine change of the machine's own key, which the machine in force
// proposes and attests itself, is signed only at the end of the witnessed
// log: the machine that anchored an interaction cannot set it aside by
// naming a next key of its own (ADR-087 Amendment 6, rule 10). Fails with
// the refusal switched off: the device signs it at the place after the
// inception, which sets the witnessed interaction aside.
func TestRule10TheMachinesOwnNewKeySetsNothingAside(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.anInteractionWitnessed(t)
	org := o.servedOnItsSite(t)
	aid := o.a.MachineAID
	code, c, body := o.start(t, `{"new_machine_key":true}`)
	if code != http.StatusOK {
		t.Fatalf("the ceremony did not start: %d %s", code, body)
	}
	token := tokenOf(t, c, o.a.OwnerAID)
	aPhoneRedeems(t, o.owner, org.URL, aid, token)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	var terms struct {
		MachineKey      string                `json:"machine_key"`
		MachineOffer    *pairingBeginResponse `json:"machine_offer"`
		MachineProposal string                `json:"machine_proposal"`
	}
	resp, err := http.Get(org.URL + "/api/signer/invites/" + token + "/ceremony-terms")
	if err != nil {
		t.Fatal(err)
	}
	err = json.NewDecoder(resp.Body).Decode(&terms)
	resp.Body.Close()
	if err != nil || terms.MachineOffer == nil || terms.MachineProposal == "" {
		t.Fatalf("the terms carry no offer and proposal of the machine's new key: %v %+v", err, terms)
	}
	events, _ := o.m.DataStore.GetEvents(aid)
	if len(events) != 2 {
		t.Fatalf("want the inception and an interaction, have %d events", len(events))
	}
	var parsed []*keri.Event
	for _, e := range events {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, ev)
	}
	first := parsed[0]
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	seal, _ := drivers.OwnerSeal(o.a.OwnerAID)
	toad := 1
	rotationAfter := func(prior *keri.Event) []byte {
		t.Helper()
		raw, err := keri.BuildRotation(keri.RotationInput{Prefix: aid, Keys: []string{terms.MachineKey, founder1},
			PriorSAID: prior.SAID, SN: int(prior.SN) + 1, NextDigests: o.founderPair(t, 2), Isith: json.RawMessage(`["1","0"]`),
			Nsith: json.RawMessage(`["1","1"]`), PriorWitnesses: first.Witnesses, Toad: &toad, Data: []json.RawMessage{seal}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	device := chi.NewRouter()
	o.owner.mountCeremonySigningRoutes(device)
	askWith := func(raw []byte, more map[string]any) (int, string, string) {
		t.Helper()
		var rec *httptest.ResponseRecorder
		eventually(t, "the witnesses hold the organisation's log", func() bool {
			asked := map[string]any{"invite_token": token, "raw_b64": base64.StdEncoding.EncodeToString(raw), "threshold": 1,
				"machine_offer": terms.MachineOffer, "machine_proposal": terms.MachineProposal}
			for k, v := range more {
				asked[k] = v
			}
			b, _ := json.Marshal(asked)
			rec = httptest.NewRecorder()
			device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
			return rec.Code != http.StatusServiceUnavailable
		})
		return rec.Code, rec.Body.String(), rec.Header().Get("Refusal-Code")
	}
	ask := func(raw []byte) (int, string, string) { t.Helper(); return askWith(raw, nil) }
	if code, body, refusal := ask(rotationAfter(first)); code != http.StatusConflict || refusal != refusedAsInteractionsSupersededByTheSameMachine {
		t.Errorf("the machine's own new key, setting an interaction aside, was answered %d %q (code %q)", code, body, refusal)
	}
	// An opening of a restore or an owner's request for a replacement that
	// nobody signed, put in the terms beside the machine's own valid
	// proposal, is the one the device checks, so the proposal beside it
	// gets nothing signed. Fails with the three proposals checked in
	// another order, or with any one of them enough.
	for _, c := range []struct {
		name    string
		more    map[string]any
		refusal string
	}{
		{"an empty request for a replacement", map[string]any{"replacement": map[string]any{}}, codeMachineKeyNotProposed},
		{"a request for a replacement that names the owner and carries no signature", map[string]any{"replacement": map[string]any{
			"organisation": aid, "claimer": o.a.OwnerAID, "expires_at": "2099-01-01T00:00:00Z"}}, codeMachineKeyNotProposed},
		{"an empty opening of a restore", map[string]any{"restore_opening": map[string]any{}}, codeNotTheApproversOpening},
	} {
		if code, body, refusal := askWith(rotationAfter(first), c.more); code != http.StatusConflict || refusal != c.refusal {
			t.Errorf("%s beside the machine's own proposal was answered %d %q (code %q), want 409 %s", c.name, code, body, refusal, c.refusal)
		}
	}
	// The same change at the end of the witnessed log is signed.
	if code, body, _ := ask(rotationAfter(parsed[1])); code != http.StatusOK {
		t.Errorf("the machine's own new key at the end of the log was answered %d %q", code, body)
	}
}

// A replacement still sets aside the interactions the machine it replaces
// signed: the owner's device signs it at the place after the newest
// establishment event.
func TestRule10AReplacementStillSetsInteractionsAside(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.anInteractionWitnessed(t)
	w, offer, code := o.aWaitingMachine(t)
	status, c, body := o.askToReplace(t, w, offer, code, o.theFoundingOwnerClaims(t), nil)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	founder := tokenOf(t, c, o.a.OwnerAID)
	if _, ready := w.founderAccepts(t, founder); !ready {
		t.Fatal("the only owner accepted and the ceremony is not ready")
	}
	w.m.completeCeremonyIfReady(w.ceremony(t))
	raw, ev := w.pending(t, founder)
	if ev.SN != 1 {
		t.Fatalf("the replacement goes at place %d, want 1, after the inception and before the interaction", ev.SN)
	}
	_, terms := w.terms(t, founder)
	device := o.theFoundersDeviceIn(t, founder, c.ID)
	b, _ := json.Marshal(map[string]any{"invite_token": founder, "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": 1, "machine_offer": offer, "replacement": terms["replacement"]})
	rec := httptest.NewRecorder()
	device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
	if rec.Code != http.StatusOK {
		t.Fatalf("the device would not sign a replacement that sets the interaction aside: %d %s", rec.Code, rec.Body)
	}
}
