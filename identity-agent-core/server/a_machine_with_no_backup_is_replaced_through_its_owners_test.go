package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/drivers"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// A machine lost with no backup is replaced through its owners (rule 12): a
// second real machine that waits to be owned, the owners' devices accepting
// and signing through the ceremony routes it serves, and the identity it
// records checked by the founding check.

// aWaitingMachine is a second machine waiting to be owned, offered from its
// screen, as the organisation o sees it: its ceremony routes, with o's owners
// and their keys. It answers that, the offer, and the claim code.
func (o *anOrganisation) aWaitingMachine(t *testing.T) (*anOrganisation, pairingBeginResponse, string) {
	t.Helper()
	m := servedAsAFoundingMachine(t, agentWithNoIdentity(t))
	if err := m.initAssetHandler(); err != nil {
		t.Fatal(err)
	}
	code := m.offeredFromItsScreen(t)
	offer, err := boxPairingBegin(http.DefaultClient, m.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Get("/api/signer/invites/{token}/ceremony-event", m.handleCeremonyEvent)
	r.Post("/api/signer/invites/{token}/ceremony-signature", m.handleCeremonySignature)
	r.Get("/api/signer/invites/{token}/ceremony-terms", m.handleCeremonyTerms)
	w := *o
	w.m, w.r = m, r
	return &w, *offer, code
}

// aClaimer is who asks a waiting machine to replace the organisation: an
// identity, its key and log, and how it signs.
type aClaimer struct {
	aid, key string
	kel      []map[string]interface{}
	sign     func(text []byte) string
}

// theFoundingOwnerClaims is the founding owner's owner identity, as their
// phone holds it.
func (o *anOrganisation) theFoundingOwnerClaims(t *testing.T) aClaimer {
	t.Helper()
	return o.anOwnerIdentityClaims(t, o.a.OwnerAID)
}

// anOwnerIdentityClaims is an owner identity aid the phone minted.
func (o *anOrganisation) anOwnerIdentityClaims(t *testing.T, aid string) aClaimer {
	t.Helper()
	key, kel, err := o.owner.ownerIdentityProof(aid)
	if err != nil {
		t.Fatal(err)
	}
	return aClaimer{aid: aid, key: key, kel: kel, sign: func(text []byte) string {
		sig, err := o.owner.signAsOwnerIdentity(aid, text)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}}
}

// askToReplace has c ask the waiting machine w to take the organisation's
// machine's place, with the log as o's machine serves it; change edits the
// request before it is sent.
func (o *anOrganisation) askToReplace(t *testing.T, w *anOrganisation, offer pairingBeginResponse, code string,
	c aClaimer, change func(map[string]any)) (int, *OwnerCeremony, string) {
	t.Helper()
	if status, err := boxExpectOwner(http.DefaultClient, w.m.srv.URL, code, c.aid); err != nil {
		t.Fatalf("the waiting machine was not told whom to expect: %d %v", status, err)
	}
	return o.sendTheReplace(t, w, offer, code, c, change)
}

// sendTheReplace is askToReplace once the machine was told whom to expect.
func (o *anOrganisation) sendTheReplace(t *testing.T, w *anOrganisation, offer pairingBeginResponse, code string,
	c aClaimer, change func(map[string]any)) (int, *OwnerCeremony, string) {
	t.Helper()
	aid := o.a.MachineAID
	present := o.m.kelToPresent(aid)
	_, kel, _, err := theLogOf(present)
	if err != nil {
		t.Fatal(err)
	}
	from, _ := newestEstablishmentOf(kel)["d"].(string)
	body := map[string]any{"exchange_id": offer.ExchangeID, "adoption_code": code, "owner_aid": c.aid,
		"owner_public_key": c.key, "owner_kel": c.kel,
		"ceremony_id": genInviteToken(), "from": from,
		"expires_at":   ceremonyNow().Add(replacementRequestLifetime).UTC().Format(time.RFC3339),
		"organisation": aid, "log": present}
	keys, ownerBytes, err := o.owner.ownerBackupSealPublicKeys(c.aid)
	if err != nil {
		t.Fatal(err)
	}
	body["backup_seal_public_keys_b64"], body["backup_seal_owner_bytes_b64"] = keys, ownerBytes
	if change != nil {
		change(body)
	}
	// The owner signs what the request names, as changed, unless the change
	// put a signature of its own in.
	if _, ok := body["owner_signature"]; !ok {
		keys, _ := body["backup_seal_public_keys_b64"].([]string)
		ownerBytes, _ := body["backup_seal_owner_bytes_b64"].([]string)
		body["owner_signature"] = c.sign(theReplacementText(t, replacementSigned{ExchangeID: offer.ExchangeID,
			Challenge: offer.Challenge, Organisation: aid, MachineKey: offer.PublicKey,
			Ceremony: body["ceremony_id"].(string), From: body["from"].(string), ExpiresAt: body["expires_at"].(string),
			BackupSealPublicKeysB64: keys, BackupSealOwnerBytesB64: ownerBytes}))
	}
	raw, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	w.m.handleReplaceAMachine(rec, httptest.NewRequest(http.MethodPost, "/api/pairing/replace", strings.NewReader(string(raw))))
	var out struct {
		Ceremony *OwnerCeremony `json:"ceremony"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Ceremony, rec.Body.String()
}

func theReplacementText(t *testing.T, r replacementSigned) []byte {
	t.Helper()
	text, err := replacementText(r)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// aTwoOfThreeOrganisation is an organisation of three owners, any two of
// whom act: the founding owner, deviceA and deviceC.
func aTwoOfThreeOrganisation(t *testing.T) *anOrganisation {
	t.Helper()
	o := aFoundedOrganisation(t)
	o.aPerson(deviceA, 30)
	o.aPerson(deviceC, 40)
	o.bringIn(t, deviceA, 1)
	o.bringIn(t, deviceC, 2)
	if _, owners := o.newest(t); len(owners) != 3 {
		t.Fatalf("the organisation names %d owners, want 3", len(owners))
	}
	return o
}

// Asking a waiting machine to replace the organisation's is refused unless an
// owner the log names asks, with the code it was offered with, and the log
// verifies; and nothing changes until owners who meet the threshold sign.
func TestAReplacementIsAskedOnlyByAnOwnerWithTheOrganisationsLog(t *testing.T) {
	o := aTwoOfThreeOrganisation(t)
	founder := o.theFoundingOwnerClaims(t)

	// Another owner identity the phone holds, which the organisation does
	// not name.
	other, _, err := o.owner.mintAMachineOwnerIdentity("other", machineKindIndividual)
	if err != nil {
		t.Fatal(err)
	}
	notAnOwner := o.anOwnerIdentityClaims(t, other)
	// Each on a machine of its own: a machine is told one claimer.
	wOther, offerOther, codeOther := o.aWaitingMachine(t)
	if status, _, body := o.askToReplace(t, wOther, offerOther, codeOther, notAnOwner, nil); status != http.StatusForbidden || !strings.Contains(body, codeNotAnOwner) {
		t.Errorf("an identity the organisation does not name asked: %d %s", status, body)
	}
	w, offer, code := o.aWaitingMachine(t)
	if _, err := boxExpectOwner(http.DefaultClient, w.m.srv.URL, code, founder.aid); err != nil {
		t.Fatal(err)
	}
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, func(b map[string]any) {
		b["adoption_code"] = "a wrong code"
	}); status != http.StatusForbidden {
		t.Errorf("the wrong code: %d %s", status, body)
	}
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, func(b map[string]any) {
		b["owner_signature"] = notAnOwner.sign([]byte("anything"))
	}); status != http.StatusForbidden {
		t.Errorf("a signature not the owner's over this request: %d %s", status, body)
	}
	if status, _, body := o.sendTheReplace(t, w, offer, code, founder, func(b map[string]any) {
		log := b["log"].([]map[string]interface{})
		cut := make([]map[string]interface{}, len(log))
		for i, rec := range log {
			cut[i] = map[string]interface{}{"raw_bytes_b64": rec["raw_bytes_b64"]}
		}
		b["log"] = cut
	}); status != http.StatusUnprocessableEntity {
		t.Errorf("a log with no signatures: %d %s", status, body)
	}
	if c, _ := w.m.DataStore.GetIdentity(); c != nil {
		t.Fatal("a refused request recorded an identity")
	}

	// Asked properly, a ceremony starts, with every owner the log names.
	status, c, body := o.sendTheReplace(t, w, offer, code, founder, nil)
	if status != http.StatusOK || c == nil || c.Replacement == nil || len(c.Invited) != 3 || c.Threshold != 2 || !c.NewMachineKey {
		t.Fatalf("the replacement did not start as the owners' ceremony: %d %s", status, body)
	}
	// One owner below the threshold makes nothing.
	if _, ready := w.founderAccepts(t, tokenOf(t, c, o.a.OwnerAID)); ready {
		t.Fatal("one owner of a two-of-three organisation made the ceremony ready")
	}
	// The waiting machine is not founded meanwhile.
	rec := httptest.NewRecorder()
	w.m.handlePairingPrepare(rec, httptest.NewRequest(http.MethodPost, "/api/pairing/prepare", strings.NewReader(`{}`)))
	if rec.Code != http.StatusConflict {
		t.Errorf("a founding was not refused while the machine replaces one: %d %s", rec.Code, rec.Body)
	}
	if c, _ := w.m.DataStore.GetIdentity(); c != nil {
		t.Fatal("the waiting machine recorded an identity before the owners signed")
	}
	// A waiting machine has no owner to abandon a replacement: a day after it
	// began it is over, and no longer stops a founding.
	setFor(t, ceremonyClock, func() time.Time { return time.Now().Add(foundingLifetime + time.Minute) })
	rec = httptest.NewRecorder()
	if w.m.refuseWhileReplacing(rec) {
		t.Errorf("a replacement a day old still stops a founding: %s", rec.Body)
	}
}

// replacedByTwoOfThree runs the replacement of o's machine by w, the founding
// owner and deviceC taking part and deviceA carried forward, and answers the
// offer and the event made.
func (o *anOrganisation) replacedByTwoOfThree(t *testing.T) (*anOrganisation, pairingBeginResponse) {
	t.Helper()
	w, offer, code := o.aWaitingMachine(t)
	status, c, body := o.askToReplace(t, w, offer, code, o.theFoundingOwnerClaims(t), func(b map[string]any) {
		if k := o.gives[o.a.OwnerAID]; k != nil {
			b["backup_seal_public_keys_b64"], b["backup_seal_owner_bytes_b64"] = []string{k.PublicKeyB64}, []string{k.OwnerBytesB64}
		}
	})
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, deviceC)
	w.founderAccepts(t, founder)
	if _, ready := w.personAccepts(t, deviceC, them); !ready {
		t.Fatal("two owners of a two-of-three organisation accepted and the ceremony is not ready")
	}
	w.m.completeCeremonyIfReady(w.ceremony(t))
	if code, out := w.personSigns(t, deviceC, them, 2); code != http.StatusAccepted {
		t.Fatalf("deviceC's signature: %d %v", code, out)
	}
	if id, _ := w.m.DataStore.GetIdentity(); id != nil {
		t.Fatal("the waiting machine recorded the identity before every owner who accepted had signed")
	}
	if code, out := w.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature, the last, did not replace the machine: %d %v", code, out)
	}
	return w, offer
}

// ensureListed fails unless keys is exactly want.
func ensureListed(t *testing.T, what string, keys, want []string) {
	t.Helper()
	if !slices.Equal(keys, want) {
		t.Fatalf("%s: %v, want %v", what, keys, want)
	}
}

// An owner's device signs a replacement only where the rotation lists first
// the key the new machine offered, and the machine's attestation vouches for
// that key; then the rotation is made with the device's own signature.
func TestAnOwnersDeviceSignsAReplacementOnlyForTheAttestedKey(t *testing.T) {
	o := aFoundedOrganisation(t)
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

	// The terms give the device the offer.
	_, terms := w.terms(t, founder)
	given, _ := json.Marshal(terms["replacement"].(map[string]any)["offer"])
	var termsOffer pairingBeginResponse
	if err := json.Unmarshal(given, &termsOffer); err != nil || termsOffer.PublicKey != offer.PublicKey || termsOffer.Attestation == "" {
		t.Fatalf("the terms do not carry the attested offer: %s", given)
	}

	device := o.theFoundersDeviceIn(t, founder, c.ID)
	asked := terms["replacement"]
	askWith := func(off pairingBeginResponse, replacement any) aDevicesAnswer {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"invite_token": founder, "raw_b64": base64.StdEncoding.EncodeToString(raw),
			"threshold": 1, "machine_offer": off, "replacement": replacement})
		rec := httptest.NewRecorder()
		device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
		a := aDevicesAnswer{code: rec.Code, body: rec.Body.String()}
		var out struct {
			Sig string `json:"signature_b64"`
			anOwnersSignaturePlace
		}
		if json.Unmarshal(rec.Body.Bytes(), &out) == nil {
			a.sig, _ = base64.StdEncoding.DecodeString(out.Sig)
			a.at = out.anOwnersSignaturePlace
		}
		return a
	}
	ask := func(off pairingBeginResponse) aDevicesAnswer { return askWith(off, asked) }
	// The owner's request for the replacement left out of the terms, or
	// not signed by the owner for this key: the device does not take the
	// new key on the waiting machine's word.
	if a := askWith(termsOffer, nil); a.code != http.StatusConflict || len(a.sig) != 0 ||
		!strings.Contains(a.body, "no proposal") {
		t.Errorf("the device signed a replacement with no owner's request: %d %s", a.code, a.body)
	}
	forged := map[string]any{}
	for k, v := range asked.(map[string]any) {
		forged[k] = v
	}
	forged["challenge"] = "another challenge"
	if a := askWith(termsOffer, forged); a.code != http.StatusConflict || len(a.sig) != 0 {
		t.Errorf("the device signed a replacement whose request the owner did not sign: %d %s", a.code, a.body)
	}
	// Another machine's offer: the rotation does not list its key first.
	other := termsOffer
	other.PublicKey = o.theMachinesKey(t)
	if a := ask(other); a.code != http.StatusConflict || len(a.sig) != 0 {
		t.Errorf("the device signed a replacement for a key other than the one listed first: %d %s", a.code, a.body)
	}
	// The offer with its attestation removed, or vouching for other keys.
	bare := termsOffer
	bare.Attestation = ""
	if a := ask(bare); a.code != http.StatusConflict || len(a.sig) != 0 {
		t.Errorf("the device signed a replacement whose machine proved nothing: %d %s", a.code, a.body)
	}
	moved := termsOffer
	moved.BackupSigningKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if a := ask(moved); a.code != http.StatusConflict || len(a.sig) != 0 {
		t.Errorf("the device signed where the attestation vouches for other keys: %d %s", a.code, a.body)
	}
	// The offer as the machine made it: the device signs, and its signature
	// makes the rotation with the machine's, last.
	a := ask(termsOffer)
	if a.code != http.StatusOK {
		t.Fatalf("the device would not sign the replacement agreed: %d %s", a.code, a.body)
	}
	sig, err := keri.EncodeIndexedSignature(a.sig, keri.SignaturePlace{Index: a.at.Index, Ondex: a.at.Ondex, CurrentOnly: a.at.CurrentOnly})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"d": ev.SAID, "sigs": []string{sig}})
	rec := httptest.NewRecorder()
	w.r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/invites/"+founder+"/ceremony-signature", strings.NewReader(string(b))))
	if rec.Code != http.StatusCreated {
		t.Fatalf("the device's signature did not replace the machine: %d %s", rec.Code, rec.Body)
	}
	if id, _ := w.m.DataStore.GetIdentity(); id == nil || id.PublicKey != offer.PublicKey {
		t.Fatalf("the new machine holds %+v", id)
	}
}

// An owner's device signs a rotation after the end of the organisation's log,
// or after its newest establishment event, superseding the interactions after
// it (KERI's recovery rotation), and nowhere else: never an interaction in
// place of another, never below an establishment event, and never after an
// event other than the one at its place.
func TestARotationSupersedesOnlyTheInteractionsAfterTheNewestEstablishmentEvent(t *testing.T) {
	o := aTwoOfThreeOrganisation(t)
	aid := o.a.MachineAID
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+aid+`","data":[{"d":"`+aid+`"}]}`)))
		if rec.Code >= 300 {
			t.Fatalf("the machine could not sign an interaction: %d %s", rec.Code, rec.Body)
		}
	}
	records := o.m.kelToPresent(aid)
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := drivers.VerifiedLogOf(aid, msgs)
	if err != nil {
		t.Fatal(err)
	}
	tip := verified.State()
	est := tip.LastEstablishment()
	if tip.SN() != est+2 {
		t.Fatalf("the log ends at %d with its newest establishment event at %d, want two interactions after it", tip.SN(), est)
	}
	digestAt := func(sn uint64) string { return verified.StateAt(sn).Digest() }
	for _, c := range []struct {
		name  string
		ev    keri.Event
		wants int // events of the log the rotation follows; 0 refused
	}{
		{"after the end", keri.Event{Ilk: "rot", SN: tip.SN() + 1, PriorSAID: tip.Digest()}, len(records)},
		{"an interaction after the end", keri.Event{Ilk: "ixn", SN: tip.SN() + 1, PriorSAID: tip.Digest()}, len(records)},
		{"superseding the interactions", keri.Event{Ilk: "rot", SN: est + 1, PriorSAID: digestAt(est)}, int(est) + 1},
		{"an interaction in place of one", keri.Event{Ilk: "ixn", SN: est + 1, PriorSAID: digestAt(est)}, 0},
		{"superseding only the second interaction", keri.Event{Ilk: "rot", SN: est + 2, PriorSAID: digestAt(est + 1)}, 0},
		{"below the newest establishment event", keri.Event{Ilk: "rot", SN: est, PriorSAID: digestAt(est - 1)}, 0},
		{"after another event than the one at its place", keri.Event{Ilk: "rot", SN: est + 1, PriorSAID: digestAt(est - 1)}, 0},
	} {
		got := theLogARotationFollows(verified, records, &c.ev)
		if len(got) != c.wants {
			t.Errorf("%s: follows %d events of the log, want %d", c.name, len(got), c.wants)
		}
	}
}
