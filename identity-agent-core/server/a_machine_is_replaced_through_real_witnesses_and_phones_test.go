package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// A machine lost with no backup is replaced end to end (rule 12): an
// organisation founded by the exchange on a real witness, a second machine
// waiting to be owned, and the founding owner's device, each the real core
// run in this test and none of them real hardware. The owner's device
// accepts through the sign_org ask, reads the organisation's log where it is
// served and checks it with the witness, checks the new machine's attestation
// and signs. The witness then holds the owners' rotation, the new machine
// signs as the organisation, and the old one, reading its witness, stops.
//
// Whoever took the old machine signed an interaction with it, which the
// witness holds, before the owners acted. The owners' rotation goes at that
// interaction's place and supersedes it (KERI's recovery rotation): the
// witness keeps the rotation there and the interaction only as superseded.
func TestAMachineIsReplacedThroughARealWitnessAndTheOwnersPhone(t *testing.T) {
	aMachineThatMayFound(t)
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	wit := aBootstrapWitness(t)
	old := aFoundingMachine(t)
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	phone := adoptingOwnerFrom(t, phraseSeed)
	rec, a := adoptWith(t, phone, map[string]interface{}{"box_url": old.srv.URL, "adoption_code": old.offeredFromItsScreen(t)})
	if a.State != store.AttemptFounded {
		t.Fatalf("the founding did not complete: %d %s", rec.Code, rec.Body.String())
	}
	aid := a.MachineAID
	afterAPass(t, "the witness holds the organisation's inception", func() bool {
		old.witnessOwnLog()
		return len(wit.holds(t, aid)) == 1
	})
	o := &anOrganisation{m: old, owner: phone, a: a, founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}}

	// Whoever took the old machine signs as the organisation, and the
	// witness holds it.
	rec = httptest.NewRecorder()
	old.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+aid+`","data":[{"d":"`+aid+`"}]}`)))
	if rec.Code >= 300 {
		t.Fatalf("the old machine could not sign an interaction: %d %s", rec.Code, rec.Body)
	}
	afterAPass(t, "the witness holds the thief's interaction", func() bool {
		old.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})
	thiefs := wit.holds(t, aid)[1]

	// The old machine is lost. A new one waits to be owned, reached through
	// the routes a running core serves.
	w, offer, code := o.aWaitingMachine(t)
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		w.m.mountSignerRoutes(r)
		w.m.mountOwnerCeremonyRoutes(r)
		r.Post("/pairing/replace", w.m.handleReplaceAMachine)
	})
	r.Get("/public/oobi/{aid}", w.m.handleOobiServe)
	site := httptest.NewServer(r)
	t.Cleanup(site.Close)

	// The founding owner asks from their phone, through the route its front
	// end calls, naming the waiting machine and the code it showed.
	status, c, body := aPhoneAsksToReplace(t, phone, aid, w.m.srv.URL, code)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	if c.Replacement == nil || c.Replacement.Offer.PublicKey != offer.PublicKey || c.Replacement.Claimer != a.OwnerAID {
		t.Fatalf("the ceremony does not name the waiting machine's offer and the owner identity the log names: %+v", c.Replacement)
	}
	token := tokenOf(t, c, a.OwnerAID)
	if signer := whoSignedTheInvite(t, token); signer == aid {
		t.Fatal("a machine that holds none of the organisation's keys signed its invite as the organisation")
	}
	if got := aPhoneRedeems(t, phone, site.URL, aid, token); got["owner_aid"] != a.OwnerAID {
		t.Fatalf("the phone agreed as %v, not the owner identity the log names", got["owner_aid"])
	}
	if c, _ := phone.DataStore.GetContact(aid); c != nil && strings.HasPrefix(c.OobiURL, site.URL) {
		t.Fatalf("the organisation was recorded at the address of the machine that asked for it: %+v", c)
	}
	if code, out := aPhoneSignsAReplacement(t, phone, site.URL, token); code != http.StatusCreated {
		t.Fatalf("the phone's signature did not replace the machine: %d %s", code, out)
	}

	id, _ := w.m.DataStore.GetIdentity()
	if id == nil || id.AID != aid || id.PublicKey != offer.PublicKey {
		t.Fatalf("the new machine holds %+v", id)
	}
	afterAPass(t, "the witness holds the owners' rotation in the thief's interaction's place", func() bool {
		w.m.witnessOwnLog()
		held := wit.holds(t, aid)
		return len(held) == 2 && held[1] != thiefs
	})
	superseded, err := wit.peer.svc.Store.GetSupersededKelEvents(aid)
	if err != nil || len(superseded) != 1 || superseded[0].EventSAID != thiefs {
		t.Fatalf("the witness does not keep the thief's interaction as superseded: %v %+v", err, superseded)
	}
	// The log the witness now holds verifies as KERI judges it, and its
	// rotation follows the inception, not the interaction.
	held, _ := wit.peer.svc.Store.GetKelEvents(aid)
	in := drivers.ValidateKELInput{AID: aid}
	for _, ev := range held {
		raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
		in.RawEvents, in.Signatures = append(in.RawEvents, raw), append(in.Signatures, ev.ControllerSignatures())
	}
	if res, err := drivers.ValidateKELFromBytes(in); err != nil || !res.KelVerified {
		t.Fatalf("the witnessed log after the replacement does not verify: %v %+v", err, res)
	}
	if rot, _ := keri.ParseEvent(in.RawEvents[1]); rot == nil || rot.Ilk != "rot" || rot.PriorSAID != held[0].EventSAID ||
		rot.Keys[0] != offer.PublicKey {
		t.Fatalf("the witness holds at place 1 %+v, not the owners' rotation after the inception", rot)
	}
	// keripy, given the inception, the thief's interaction and then the
	// owners' rotation, takes the rotation in the interaction's place.
	superseding := anOrganisationsCase(t,
		"organisation/replacement-supersedes-an-interaction", "the owners' rotation at the place of an interaction the lost machine signed",
		[]anEvent{{RawB64: held[0].RawBytesB64, Sigs: held[0].ControllerSignatures()},
			{RawB64: superseded[0].RawBytesB64, Sigs: superseded[0].ControllerSignatures()},
			{RawB64: held[1].RawBytesB64, Sigs: held[1].ControllerSignatures()}}, false)
	rec = httptest.NewRecorder()
	w.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+aid+`","data":[{"d":"`+aid+`"}]}`)))
	if rec.Code >= 300 {
		t.Fatalf("the new machine could not sign as the organisation: %d %s", rec.Code, rec.Body)
	}

	// The old machine reads its witness, as its witnessing pass does, and
	// stops signing as the organisation.
	if stopped, err := old.stopSigningWhereTheLogDoesNotListThisMachine(); !stopped || err != nil {
		t.Fatalf("the old machine did not stop on reading the owners' rotation from its witness: %v", err)
	}
	rec = httptest.NewRecorder()
	old.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"`+aid+`","data":[{"d":"`+aid+`"}]}`)))
	if rec.Code != http.StatusConflict {
		t.Errorf("the old machine still signs: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	old.handleIdentity(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var said IdentityResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &said)
	if said.NoLongerListed == "" {
		t.Errorf("the old machine does not say it is no longer listed: %s", rec.Body)
	}
	keripyAlsoJudges(t, organisationSuperseding, []aJudgedCase{superseding})
}

// aPhoneAsksToReplace is a phone's front end asking its own Identity Agent to
// have the machine at box take the organisation's lost machine's place.
func aPhoneAsksToReplace(t *testing.T, phone *CoreServer, organisation, box, code string) (int, *OwnerCeremony, string) {
	t.Helper()
	r := chi.NewRouter()
	r.Post("/api/organisations/{aid}/replace-machine", phone.handleAskToReplaceAMachine)
	b, _ := json.Marshal(map[string]string{"box_url": box, "adoption_code": code})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/organisations/"+organisation+"/replace-machine", strings.NewReader(string(b))))
	var out struct {
		Ceremony *OwnerCeremony `json:"ceremony"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Ceremony, rec.Body.String()
}

// aPhoneSignsAReplacement is aPhoneSigns for a replacement: the front end
// reads the terms, and hands the new machine's offer to its own Identity
// Agent with the request to sign.
func aPhoneSignsAReplacement(t *testing.T, phone *CoreServer, base, token string) (int, string) {
	t.Helper()
	get := func(path string, into any) {
		t.Helper()
		resp, err := http.Get(base + "/api/signer/invites/" + token + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s for %s: %v", path, token, err)
		}
		defer resp.Body.Close()
		_ = json.NewDecoder(resp.Body).Decode(into)
	}
	var offered struct {
		Raw string `json:"raw_b64"`
		D   string `json:"d"`
	}
	get("/ceremony-event", &offered)
	var terms struct {
		Threshold   int             `json:"threshold"`
		Replacement json.RawMessage `json:"replacement"`
	}
	get("/ceremony-terms", &terms)
	var replacement struct {
		Offer pairingBeginResponse `json:"offer"`
	}
	_ = json.Unmarshal(terms.Replacement, &replacement)
	r := chi.NewRouter()
	phone.mountCeremonySigningRoutes(r)
	b, _ := json.Marshal(map[string]any{"invite_token": token, "raw_b64": offered.Raw, "threshold": terms.Threshold,
		"machine_offer": replacement.Offer, "replacement": terms.Replacement,
		"revealed": whatAPhoneReads(t, phone, base, token).revealed})
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
	if rec.Code != http.StatusOK {
		t.Fatalf("the phone's Identity Agent would not sign: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Sig string `json:"signature_b64"`
		anOwnersSignaturePlace
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	sigBytes, _ := base64.StdEncoding.DecodeString(out.Sig)
	sig, err := keri.EncodeIndexedSignature(sigBytes, keri.SignaturePlace{Index: out.Index, Ondex: out.Ondex, CurrentOnly: out.CurrentOnly})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"d": offered.D, "sigs": []string{sig}})
	resp, err := http.Post(base+"/api/signer/invites/"+token+"/ceremony-signature", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var answer map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&answer)
	s, _ := json.Marshal(answer)
	return resp.StatusCode, string(s)
}

// An owner's device asks a waiting machine to replace the organisation's only
// once the machine's attestation vouches for the key it offers, and only for
// an organisation whose log it keeps and names one of its owner identities.
// Refused, it tells the machine nothing: not whom to expect, and no request.
func TestAnOwnersDeviceAsksToReplaceOnlyAnAttestedMachineForItsOwnOrganisation(t *testing.T) {
	o := aFoundedOrganisation(t)
	w, offer, code := o.aWaitingMachine(t)

	// The waiting machine, reached through something that offers its key
	// with another key put in its place: the attestation then vouches for a
	// key the offer does not name.
	other := aFreshKey(t).pub
	var told []string
	swapped := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		told = append(told, r.Method+" "+r.URL.Path)
		if r.URL.Path != "/api/pairing/begin" {
			http.Error(rw, "not offered here", http.StatusTeapot)
			return
		}
		forged := offer
		forged.PublicKey = other
		writeJSON(rw, forged)
	}))
	t.Cleanup(swapped.Close)
	status, _, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, swapped.URL, code)
	if status != http.StatusConflict || !strings.Contains(body, reasonAttestationRefused) {
		t.Fatalf("a machine whose attestation does not vouch for the key it offers was asked: %d %s", status, body)
	}
	if len(told) != 1 {
		t.Fatalf("the device told a machine it refused more than to offer: %v", told)
	}

	// A device that keeps no log of the organisation asks nothing.
	somebodyElse := agentWithNoIdentity(t)
	told = nil
	status, _, body = aPhoneAsksToReplace(t, somebodyElse, o.a.MachineAID, swapped.URL, code)
	if status != http.StatusConflict || !strings.Contains(body, codeNotAnOwner) || len(told) != 0 {
		t.Fatalf("a device that keeps no log of the organisation asked: %d %s %v", status, body, told)
	}

	// The genuine machine is asked, as the owner identity the log names.
	status, c, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, w.m.srv.URL, code)
	if status != http.StatusOK || c == nil || c.Replacement == nil || c.Replacement.Claimer != o.a.OwnerAID {
		t.Fatalf("the genuine machine was not asked as the owner identity the log names: %d %s", status, body)
	}
}
