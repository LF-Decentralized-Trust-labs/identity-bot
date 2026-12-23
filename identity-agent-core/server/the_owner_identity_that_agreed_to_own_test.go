package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// theOwnerKeyListedFor is the key o's own log lists for aid now.
func (o *anOrganisation) theOwnerKeyListedFor(t *testing.T, aid string) string {
	t.Helper()
	_, kel, _, err := theLogOf(recordsOf(o.m.kelToPresent(o.a.MachineAID)))
	if err != nil {
		t.Fatal(err)
	}
	owners, err := drivers.OwnersWithKeys(kel)
	if err != nil {
		t.Fatal(err)
	}
	for _, own := range owners {
		if own.AID == aid {
			return own.Key
		}
	}
	t.Fatalf("the organisation's log lists no key for %s", aid)
	return ""
}

func recordsOf(presented any) (records []map[string]interface{}) {
	raw, _ := json.Marshal(presented)
	_ = json.Unmarshal(raw, &records)
	return records
}

// thePhoneBringsIn brings the person whose phone is phone in to o, reached at
// at, through both phones' real acts.
func (o *anOrganisation) thePhoneBringsIn(t *testing.T, phone *CoreServer, at string) (aid string) {
	t.Helper()
	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founder, pat := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	aPhoneRedeems(t, o.owner, at, o.a.MachineAID, founder)
	aid, _ = aPhoneRedeems(t, phone, at, o.a.MachineAID, pat)["owner_aid"].(string)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := aPhoneSigns(t, phone, at, pat, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	if code, out := aPhoneSigns(t, o.owner, at, founder, 1); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature: %d %s", code, out)
	}
	o.founderNext++
	return aid
}

// eachOwnerAnswersAsThemselves starts a ceremony of o and has each phone
// accept its own invite, as the owner identity it is already named by.
func (o *anOrganisation) eachOwnerAnswersAsThemselves(t *testing.T, at string, phones map[string]*CoreServer) {
	t.Helper()
	code, c, body := o.start(t, `{"invite":["Sam"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	for aid, phone := range phones {
		before := ownerIdentitiesOn(t, phone)
		if got := aPhoneRedeems(t, phone, at, o.a.MachineAID, tokenOf(t, c, aid))["owner_aid"]; got != aid {
			t.Errorf("the owner %s answered as %v", aid, got)
		}
		if ownerIdentitiesOn(t, phone) != before {
			t.Errorf("the phone of %s made another owner identity", aid)
		}
	}
}

// Every owner of an organisation answers its next change as the owner identity
// they already have there: the one who founded it, and one brought in by a
// ceremony.
func TestEveryOwnerAnswersTheNextChangeAsThemselves(t *testing.T) {
	o := aFoundedOrganisation(t)
	at := o.servedOnItsSite(t).URL
	pat := adoptingOwner(t)
	patAID := o.thePhoneBringsIn(t, pat, at)
	o.eachOwnerAnswersAsThemselves(t, at, map[string]*CoreServer{o.a.OwnerAID: o.owner, patAID: pat})
}

// And so they do on the machine that takes the place of a lost one, an owner
// who took no part in the replacement included. That owner may also be the one
// who asks for it.
func TestEveryOwnerAnswersOnAMachineThatTookTheLostOnesPlace(t *testing.T) {
	o := aFoundedOrganisation(t)
	at := o.servedOnItsSite(t).URL
	pat := adoptingOwner(t)
	patAID := o.thePhoneBringsIn(t, pat, at)
	afterAPass(t, "the witness holds the organisation's log", func() bool {
		o.m.witnessOwnLog()
		held, err := o.owner.readTheWitnessedLog(o.a.MachineAID, recordsOf(o.m.kelToPresent(o.a.MachineAID))[:1], 1, 1)
		return err == nil && len(held.beyond) == 1
	})

	// The log this phone kept when it met the organisation.
	if err := pat.DataStore.SaveContactKEL(store.ContactKELRecord{AID: o.a.MachineAID, KelVerified: true,
		KEL: recordsOf(o.m.kelToPresent(o.a.MachineAID))[:1], CurrentPublicKey: o.theMachinesKey(t)}); err != nil {
		t.Fatal(err)
	}
	w, _, code := o.aWaitingMachine(t)
	if status, c, body := aPhoneAsksToReplace(t, pat, o.a.MachineAID, w.m.srv.URL, code); status != http.StatusOK ||
		c.Replacement == nil || c.Replacement.Claimer != patAID {
		t.Fatalf("the owner brought in could not ask for a new machine: %d %s", status, body)
	}

	w, _, code = o.aWaitingMachine(t)
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		w.m.mountSignerRoutes(r)
		w.m.mountOwnerCeremonyRoutes(r)
	})
	r.Get("/public/oobi/{aid}", w.m.handleOobiServe)
	site := httptest.NewServer(r)
	t.Cleanup(site.Close)
	status, c, body := aPhoneAsksToReplace(t, o.owner, o.a.MachineAID, w.m.srv.URL, code)
	if status != http.StatusOK {
		t.Fatalf("the replacement did not start: %d %s", status, body)
	}
	founder := tokenOf(t, c, o.a.OwnerAID)
	aPhoneRedeems(t, o.owner, site.URL, o.a.MachineAID, founder)
	w.m.completeCeremonyIfReady(w.ceremony(t))
	if code, out := aPhoneSignsAReplacement(t, o.owner, site.URL, founder); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature did not replace the machine: %d %s", code, out)
	}
	carried := &anOrganisation{m: w.m, owner: o.owner, a: o.a, r: w.r, people: map[string][]aSigner{}, next: map[string]int{}}
	carried.eachOwnerAnswersAsThemselves(t, site.URL, map[string]*CoreServer{o.a.OwnerAID: o.owner, patAID: pat})
}

// anOrganisationsEvent is one event, as a log keeps it, of an organisation with
// no witness that names owner: its inception at sn 0, else a rotation. The keys
// in signers sign it at the first places it lists. said is its digest.
func anOrganisationsEvent(t *testing.T, sn int, aid, prior, kt, nt string, keys, next []string, owner string, signers []ed25519.PrivateKey) (rec map[string]interface{}, said string) {
	t.Helper()
	list := func(l []string) string { b, _ := json.Marshal(l); return string(b) }
	blank := strings.Repeat("#", 44)
	head, tail := `"t":"icp","d":"`+blank+`","i":"`+blank+`","s":"0"`, `"b":[],"c":[]`
	if sn > 0 {
		head = fmt.Sprintf(`"t":"rot","d":"%s","i":"%s","s":"%x","p":"%s"`, blank, aid, sn, prior)
		tail = `"br":[],"ba":[]`
	}
	text := `{"v":"KERI10JSON000000_",` + head + `,"kt":` + kt + `,"k":` + list(keys) + `,"nt":` + nt + `,"n":` + list(next) +
		`,"bt":"0",` + tail + `,"a":[{"i":"` + owner + `","s":"0","d":"` + owner + `"}]}`
	text = strings.Replace(text, "KERI10JSON000000_", fmt.Sprintf("KERI10JSON%06x_", len(text)), 1)
	said = iacrypto.Blake3QB64Must([]byte(text))
	text = strings.ReplaceAll(text, blank, said)
	var sigs []string
	for i, key := range signers {
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, []byte(text)), keri.SamePlace(i))
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	return map[string]interface{}{"event_json": text, "raw_bytes_b64": base64.StdEncoding.EncodeToString([]byte(text)),
		"cesr_signature": sigs[0], "cesr_signatures": sigs, "sequence_number": sn}, said
}

// anotherOrganisation is an organisation with keys of its own whose log names
// owner, listing at each event the key ownerKeys gives, or, for "", one of its
// own. Its machine's key signs for it alone, and it signs each event with every
// key of its own the event lists.
type anotherOrganisation struct {
	aid     string
	records []map[string]interface{}
	seed    []byte // its key in force
}

func anotherOrganisationNaming(t *testing.T, owner string, ownerKeys ...string) anotherOrganisation {
	t.Helper()
	seedAt := func(b int) []byte { return bytes.Repeat([]byte{byte(b)}, 32) }
	priv := func(b int) ed25519.PrivateKey { return ed25519.NewKeyFromSeed(seedAt(b)) }
	pub := func(b int) string { return iacrypto.VerkeyQB64(priv(b).Public().(ed25519.PublicKey)) }
	digest := func(b int) string {
		d, err := iacrypto.NextKeyDigest(pub(b))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	var org anotherOrganisation
	prior := ""
	for sn, listed := range ownerKeys {
		machine, its := 100+2*sn, 101+2*sn
		signers := []int{machine}
		if listed == "" {
			listed, signers = pub(its), append(signers, its)
		}
		var rec map[string]interface{}
		keys := []ed25519.PrivateKey{}
		for _, b := range signers {
			keys = append(keys, priv(b))
		}
		rec, prior = anOrganisationsEvent(t, sn, org.aid, prior, `["1","0"]`, `"1"`, []string{pub(machine), listed},
			[]string{digest(machine + 2), digest(its + 2)}, owner, keys)
		if sn == 0 {
			org.aid = prior
		}
		org.records = append(org.records, rec)
		org.seed = seedAt(machine)
	}
	return org
}

// A phone answers an organisation only as an owner identity that agreed to own
// it. Where the log names one of its own that did not, the invite is refused,
// whoever signed it, and nothing is sent, made or recorded.
func TestAPhoneAnswersOnlyAnOrganisationItsOwnerAgreedToOwn(t *testing.T) {
	o := aFoundedOrganisation(t)
	at := o.servedOnItsSite(t).URL
	pat := adoptingOwner(t)
	patAID := o.thePhoneBringsIn(t, pat, at)
	founders, pats := o.theOwnerKeyListedFor(t, o.a.OwnerAID), o.theOwnerKeyListedFor(t, patAID)

	for _, tc := range []struct {
		name  string
		phone *CoreServer
		owner string
		keys  []string
	}{
		{"a founding owner", o.owner, o.a.OwnerAID, []string{founders}},
		{"a founding owner, after a rotation", o.owner, o.a.OwnerAID, []string{"", "", founders}},
		{"an owner brought in", pat, patAID, []string{pats}},
		{"an owner brought in, with no key of theirs", pat, patAID, []string{"", ""}},
		{"an owner brought in, after a rotation", pat, patAID, []string{"", "", pats}},
	} {
		org := anotherOrganisationNaming(t, tc.owner, tc.keys...)
		sent := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				sent++
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"aid": org.aid, "status": "accepted", "kel": org.records})
		}))
		t.Cleanup(srv.Close)
		if _, err := theVerifiedLogServedAt(org.aid, srv.URL+"/public/oobi/"+org.aid); err != nil {
			t.Fatalf("%s: its log is refused for another reason: %v", tc.name, err)
		}
		tc.phone.verifyParty = func(aid, _, _ string) (login.VerifiedParty, error) { return login.PartyForATest(aid), nil }
		for _, signer := range []string{org.aid, "ESOMEBODYELSE"} {
			p := signerPayload{OrgName: "Test Organisation", OrgAID: org.aid, SiteAID: org.aid, InviteToken: "tok"}.asItsOrganisationSignsAt(srv.URL)
			p.SignerOOBI = srv.URL + "/public/oobi/" + signer
			ask, _ := json.Marshal(p)
			ctx := AskContext{Base: srv.URL, Token: "tok", AskBytes: ask, T: 4}
			before := ownerIdentitiesOn(t, tc.phone)
			_, err := addSignerAsk{}.Execute(tc.phone, ctx, ScanDecision{Approved: true})
			if !errors.Is(err, errNeverAgreedToOwn) {
				t.Errorf("%s, signed by %s: %v", tc.name, signer, err)
			}
			if signer != org.aid {
				if _, err := (addSignerAsk{}).Preview(tc.phone, ctx); !errors.Is(err, errNeverAgreedToOwn) {
					t.Errorf("%s, signed by %s, is shown: %v", tc.name, signer, err)
				}
			}
			if ownerIdentitiesOn(t, tc.phone) != before {
				t.Errorf("%s, signed by %s: the phone made an owner identity", tc.name, signer)
			}
		}
		if c, _ := tc.phone.DataStore.GetContact(org.aid); sent != 0 || c != nil {
			t.Errorf("%s: the phone sent %d answers and recorded %+v", tc.name, sent, c)
		}
		// Nor does the phone have a machine take that organisation's place.
		_, kel, _, err := theLogOf(org.records)
		if err != nil {
			t.Fatal(err)
		}
		if err := tc.phone.DataStore.SaveContactKEL(store.ContactKELRecord{AID: org.aid, KelVerified: true, KEL: org.records,
			CurrentPublicKey: iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(org.seed).Public().(ed25519.PublicKey))}); err != nil {
			t.Fatal(err)
		}
		if status, _, body := aPhoneAsksToReplace(t, tc.phone, org.aid, srv.URL, "code"); status != http.StatusForbidden || sent != 0 {
			t.Errorf("%s: a new machine asked for: %d %s, %d sent", tc.name, status, body, sent)
		}
		if owner, err := tc.phone.theOwnerIdentityThatAgreed(org.aid, org.records, kel); owner != "" || !errors.Is(err, errNeverAgreedToOwn) {
			t.Errorf("%s: %q, %v", tc.name, owner, err)
		}
	}
}

// Where a log names more than one owner identity a device holds, the device
// answers as the one that agreed, whichever it made first, and never as one it
// has given up.
func TestADeviceAnswersAsTheOneOfItsOwnersThatAgreed(t *testing.T) {
	device := adoptingOwner(t)
	var made []string
	var seals []interface{}
	for range 2 {
		aid, _, err := device.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
		if err != nil {
			t.Fatal(err)
		}
		made = append(made, aid)
		seals = append(seals, map[string]interface{}{"i": aid, "s": "0", "d": aid})
	}
	kel := []map[string]interface{}{{"t": "icp", "a": seals}}
	if got, err := device.theOwnerIdentityThatAgreed("EORG", nil, kel); got != "" || !errors.Is(err, errNeverAgreedToOwn) {
		t.Fatalf("with neither agreed: %q, %v", got, err)
	}
	itAgreedToOwn(t, device, made[1], "EORG")
	if got, err := device.theOwnerIdentityThatAgreed("EORG", nil, kel); err != nil || got != made[1] {
		t.Fatalf("with the second agreed: %q, %v", got, err)
	}
	if err := device.DataStore.GiveUpMachineOwnerIdentity(made[0], "EORG"); err != nil {
		t.Fatal(err)
	}
	if got, err := device.theOwnerIdentityThatAgreed("EORG", nil, []map[string]interface{}{{"t": "icp", "a": seals[:1]}}); err != nil || got != "" {
		t.Fatalf("one given up answers: %q, %v", got, err)
	}
}

// The rule holds at the signature too, for an invite this device accepted
// earlier: it signs a rotation of an organisation that names its owner only
// where that owner agreed to own it.
func TestADeviceSignsOnlyForAnOrganisationItsOwnerAgreedToOwn(t *testing.T) {
	o := aFoundedOrganisation(t)
	at := o.servedOnItsSite(t).URL
	pat := adoptingOwner(t)
	patAID := o.thePhoneBringsIn(t, pat, at)
	root, err := secureenclave.LoadRootSeed(pat.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	machine := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{100}, 32))
	verkey := func(k ed25519.PrivateKey) string { return iacrypto.VerkeyQB64(k.Public().(ed25519.PublicKey)) }
	// The event at sn, listing for Pat the key and next pair their device makes.
	event := func(sn int, aid, prior string) (map[string]interface{}, string) {
		key, err := ownerKeyAt(root, patAID, uint32(sn))
		if err != nil {
			t.Fatal(err)
		}
		next, err := ownerCommitmentAt(root, patAID, uint32(sn+1))
		if err != nil {
			t.Fatal(err)
		}
		k, kt, n, nt, _, err := theOwnersKeyState{MachineKey: verkey(machine), Threshold: 1,
			Owners: []anOwnersPlace{{AID: patAID, Key: verkey(key), Next: []string{next.Classical, next.PostQuantum}}}}.rotation()
		if err != nil {
			t.Fatal(err)
		}
		return anOrganisationsEvent(t, sn, aid, prior, string(kt), string(nt), k, n, patAID, []ed25519.PrivateKey{machine})
	}
	icp, aid := event(0, "", "")
	rot, _ := event(1, aid, aid)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"aid": aid, "kel": []any{icp}})
	}))
	defer srv.Close()
	if err := pat.keepCeremonyInvite("tok", redeemedInvite{base: srv.URL, siteAID: aid, siteOOBI: srv.URL + "/public/oobi/" + aid,
		ceremony: true, redeemer: patAID}); err != nil {
		t.Fatal(err)
	}
	sign := func() *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"invite_token": "tok", "raw_b64": rot["raw_bytes_b64"], "threshold": 1})
		rec := httptest.NewRecorder()
		pat.handleSignACeremonyRotation(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", bytes.NewReader(body)))
		return rec
	}
	if rec := sign(); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "nothing shows that you agreed") {
		t.Fatalf("where Pat did not agree: %d %s", rec.Code, rec.Body)
	}
	itAgreedToOwn(t, pat, patAID, aid)
	if rec := sign(); rec.Code != http.StatusOK {
		t.Fatalf("where Pat agreed: %d %s", rec.Code, rec.Body)
	}
}

// A founding owner's signature on a later rotation shows that they agreed, as
// that of an owner brought in does, wherever the event before lists their key.
func TestAFoundingOwnersSignatureShowsTheyAgreed(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.thePhoneBringsIn(t, adoptingOwner(t), o.servedOnItsSite(t).URL)
	itAgreedToOwn(t, o.owner, o.a.OwnerAID, "")
	records := recordsOf(o.m.kelToPresent(o.a.MachineAID))
	_, kel, _, err := theLogOf(records)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := o.owner.theOwnerIdentityThatAgreed(o.a.MachineAID, records, kel); err != nil || got != o.a.OwnerAID {
		t.Fatalf("answers as %q, %v", got, err)
	}
}

// A device restored from a copy made before the founding was finished has no
// record of the anchor. It reads it from the witnesses of the owner's own key
// log, and until they can be read it answers as nobody.
func TestAnOwnerRestoredFromAnEarlyCopyAnswersAsThemselves(t *testing.T) {
	theCopyIsComparedAfter(t, time.Hour)
	rl := aPhonesWorld(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	w := aBootstrapWitness(t)
	machine := aFoundingMachine(t)
	phone := aStartedDevice(t, rl)
	if w := handsOver(t, phone); w.Code != http.StatusCreated {
		t.Fatal(w.Body)
	}
	foundsWithTheWordsKey(t, phone)
	acceptsThatBox(phone)
	phone.measurementPolicy = nil

	// The machine cannot be reached at first, and the copy is made then.
	answers, reached := machine.srv.Config.Handler, false
	machine.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !reached {
			http.Error(w, "not reached", http.StatusServiceUnavailable)
			return
		}
		answers.ServeHTTP(w, r)
	})
	var a store.FoundingAttempt
	ask := func(path, body string) {
		rec := httptest.NewRecorder()
		phone.buildRouter().ServeHTTP(rec, local(http.MethodPost, path, body))
		_ = json.Unmarshal(rec.Body.Bytes(), &a)
	}
	ask("/api/pairing/adopt", string(mustJSON(t, map[string]interface{}{
		"box_url": machine.srv.URL, "adoption_code": machine.offeredFromItsScreen(t), "kind": "organisation"})))
	early, _ := theCopyKeptOnTheDevice(t, phone, "early.iab")
	reached = true
	ask("/api/pairing/attempts/"+a.ID+"/resume", "")
	if a.State != store.AttemptFounded {
		t.Fatalf("the founding was not finished: %+v", a)
	}
	afterAPass(t, "the witness holds the owner's anchor", func() bool {
		events, err := phone.DataStore.GetEvents(a.OwnerAID)
		if err != nil || len(events) != 2 {
			return false
		}
		held, err := phone.readTheWitnessedLog(a.OwnerAID, ownLogForVerification(events[:1]), 1, 1)
		return err == nil && len(held.beyond) == 1
	})
	phone.Stop()

	restored := aStartedDevice(t, rl)
	asksWhatAFrontEndAsksBeforeTheHandoff(t, restored)
	if rec := restoreThrough(t, restored, early, sealTestMnemonic); rec.Code != http.StatusOK {
		t.Fatalf("the restore: %d %s", rec.Code, rec.Body)
	}
	if id, known, err := restored.DataStore.MachineOwnerIdentity(a.OwnerAID); err != nil || !known || id.AnchoredM != "" {
		t.Fatalf("the copy is not from before the anchor: %+v %v %v", id, known, err)
	}
	records := recordsOf(machine.kelToPresent(a.MachineAID))
	_, kel, _, err := theLogOf(records)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restored.theOwnerIdentityThatAgreed(a.MachineAID, records, kel); err != nil || got != a.OwnerAID {
		t.Fatalf("the restored device answers as %q, %v", got, err)
	}
	// The anchor is of that organisation and no other.
	other := anotherOrganisationNaming(t, a.OwnerAID, "")
	_, otherKEL, _, err := theLogOf(other.records)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := restored.theOwnerIdentityThatAgreed(other.aid, other.records, otherKEL); got != "" || !errors.Is(err, errNeverAgreedToOwn) {
		t.Fatalf("another organisation is answered as %q, %v", got, err)
	}
	w.down.Store(true)
	if got, err := restored.theOwnerIdentityThatAgreed(a.MachineAID, records, kel); got != "" || err == nil || errors.Is(err, errNeverAgreedToOwn) {
		t.Fatalf("with no witness reached: %q, %v", got, err)
	}
}
