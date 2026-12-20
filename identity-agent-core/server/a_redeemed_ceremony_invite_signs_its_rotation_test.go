package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// aCeremonyDevice is a phone's Identity Agent that accepted an invitation into
// an ownership ceremony of a real organisation identity: one whose key history
// the organisation serves at its address and a real witness holds.
type aCeremonyDevice struct {
	s       *CoreServer
	org     *rotatingController
	witness *peerAgent
	served  []map[string]interface{} // what the organisation's address serves
	r       chi.Router
	root    []byte
	// owner is this device's identifier with the organisation, which its
	// owner keys are made from and which the organisation's log names.
	owner string
}

func aCeremonyDeviceOf(t *testing.T) *aCeremonyDevice {
	t.Helper()
	var wit *peerAgent
	d := aCeremonyDeviceFor(t, func() *rotatingController {
		var org *rotatingController
		wit, org = witnessedController(t)
		pointTheBootstrapPoolAt(t, wit.witnessKey, servedThroughTheRealRouter(t, wit))
		return org
	})
	d.witness = wit
	return d
}

// aCeremonyDeviceFor is aCeremonyDeviceOf for the organisation witnessed
// makes, once the device has accepted its invitation: witnessed sets up the
// organisation's witnesses and puts them in the pool.
func aCeremonyDeviceFor(t *testing.T, witnessed func() *rotatingController) *aCeremonyDevice {
	t.Helper()
	app := newInvitingApp(t)
	d := &aCeremonyDevice{s: redeemedAgent(t, app)}
	d.org = witnessed()
	d.served = presentedInception(t, d.org)
	orgSite := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/public/oobi/"+d.org.aid {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kel": d.served})
	}))
	t.Cleanup(orgSite.Close)
	in := redeemedInvite{base: app.URL, siteAID: d.org.aid, siteOOBI: orgSite.URL + "/public/oobi/" + d.org.aid, ceremony: true}
	d.s.redeemedInvites.remember("tok", in)
	if err := d.s.keepCeremonyInvite("tok", in); err != nil {
		t.Fatal(err)
	}
	rel, err := d.s.loginHandler.GetOrCreateRelationship(login.PartyForATest(in.siteAID), &login.ChallengeBundle{SiteAID: in.siteAID, SiteOOBI: in.siteOOBI})
	if err != nil {
		t.Fatal(err)
	}
	d.owner = rel.PairwiseAID
	ownerSealOf = d.owner
	t.Cleanup(func() { ownerSealOf = "" })
	if d.root, err = secureenclave.LoadRootSeed(d.s.DataDir); err != nil {
		t.Fatal(err)
	}
	d.r = chi.NewRouter()
	d.s.mountCeremonySigningRoutes(d.r)
	return d
}

func (d *aCeremonyDevice) pub(t *testing.T, gen int) ed25519.PublicKey {
	t.Helper()
	k, err := ownerKeyAt(d.root, d.owner, uint32(gen))
	if err != nil {
		t.Fatal(err)
	}
	return k.Public().(ed25519.PublicKey)
}

func (d *aCeremonyDevice) ask(token string, gen int, raw []byte) *httptest.ResponseRecorder {
	b, _ := json.Marshal(map[string]any{"invite_token": token, "generation": gen, "raw_b64": base64.StdEncoding.EncodeToString(raw)})
	return theDeviceAnswers(d.r, b)
}

// commits is what this device derives to commit to at [gen]: the classical
// digest of that generation's key and its post-quantum partner.
func (d *aCeremonyDevice) commits(t *testing.T, gen int) ownerCommitment {
	t.Helper()
	c, err := ownerCommitmentAt(d.root, d.owner, uint32(gen))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// rotation is a rotation of [prefix] at place [sn] after [prior], revealing
// [keys], and its digest. It commits to the keys' digests and, as an
// organisation that kept this device's commitments would, to this device's
// commitment for each of the two generations after its own.
func (d *aCeremonyDevice) rotation(t *testing.T, prefix string, sn uint64, prior string, keys ...ed25519.PublicKey) ([]byte, string) {
	t.Helper()
	var next []string
	for _, k := range keys {
		dg, _ := keri.NextDigest(iacrypto.VerkeyQB64(k))
		next = append(next, dg)
	}
	for g := 1; g <= 2; g++ {
		c := d.commits(t, g)
		for _, dg := range []string{c.Classical, c.PostQuantum} {
			if !slices.Contains(next, dg) {
				next = append(next, dg)
			}
		}
	}
	return ceremonyRotationCommitting(t, prefix, sn, prior, keys, next)
}

// ownerSealOf is the owner the rotations a test builds name by a seal, as an
// ownership change names its owners; empty names nobody.
var ownerSealOf string

// ceremonyRotationCommitting is a rotation revealing [keys] and committing to
// exactly [next].
func ceremonyRotationCommitting(t *testing.T, prefix string, sn uint64, prior string, keys []ed25519.PublicKey, next []string) ([]byte, string) {
	t.Helper()
	var ks []string
	for _, k := range keys {
		ks = append(ks, iacrypto.VerkeyQB64(k))
	}
	// A ceremony's rotation names its owners by a seal (drivers.OwnerSeal).
	var data []json.RawMessage
	if ownerSealOf != "" {
		seal, err := drivers.OwnerSeal(ownerSealOf)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, seal)
	}
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: prefix, Keys: ks, PriorSAID: prior, SN: int(sn), NextDigests: next, Data: data})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ev.SAID
}

func signedBy(w *httptest.ResponseRecorder, pub ed25519.PublicKey, raw []byte) bool {
	var got struct {
		Sig string `json:"signature_b64"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	sig, _ := base64.StdEncoding.DecodeString(got.Sig)
	return w.Code == http.StatusOK && ed25519.Verify(pub, raw, sig)
}

// The device that accepted an invitation into an ownership ceremony makes the
// signature its owner key owes over a rotation, and nothing else: only a
// rotation of the organisation that invited it, only for an invitation it
// accepted into a ceremony, and only the one rotation a ceremony is.
func TestADeviceSignsOnlyARotationOfTheOrganisationThatInvitedIt(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 88, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, o.bringingIn(t, c))
	someKey := ed25519.NewKeyFromSeed(seedOf(3)).Public().(ed25519.PublicKey)
	someNext, _ := keri.NextDigest(iacrypto.VerkeyQB64(someKey))
	other, _ := ceremonyRotationCommitting(t, "EOTHERAID", 1, "EOTHERAID", []ed25519.PublicKey{someKey}, []string{someNext})
	ask := func(token string, gen int, raw []byte) int {
		b, _ := json.Marshal(map[string]any{"invite_token": token, "generation": gen, "threshold": 1,
			"raw_b64": base64.StdEncoding.EncodeToString(raw)})
		return theDeviceAnswers(r, b).Code
	}
	for name, c := range map[string]struct{ got, want int }{
		"a rotation of some other identity":        {ask("tok", 0, other), http.StatusBadRequest},
		"a second stage, which no ceremony has":    {ask("tok", 1, raw), http.StatusBadRequest},
		"an invitation this device never accepted": {ask("other", 0, raw), http.StatusNotFound},
		"bytes that are not an event":              {ask("tok", 0, []byte("sign me")), http.StatusBadRequest},
	} {
		if c.got != c.want {
			t.Errorf("%s: answered %d, want %d", name, c.got, c.want)
		}
	}
	// An invitation accepted as anything but an owner identity this device
	// holds (ADR-030 Amendment 5) is not signed for.
	o.owner.redeemedInvites.remember("as-another", redeemedInvite{siteAID: o.a.MachineAID, ceremony: true})
	if got := ask("as-another", 0, raw); got != http.StatusConflict {
		t.Errorf("an invitation accepted as no owner identity was answered %d, want 409", got)
	}
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, cs); !a.signedWith(founder1, raw) {
		t.Fatalf("the rotation the person agreed to was not signed: %d %s", a.code, a.body)
	}
}

// Once a device has signed an event at a place in the organisation's key
// history, it signs that event again (an answer lost on the way back), with
// the same key at the same place, and no other there: two signed events at one
// place are two histories.
func TestADeviceSignsOneEventAtEachPlaceOfTheOrganisationsLog(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 89, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	r := o.theFoundersDevice(t, "tok")
	change := o.bringingIn(t, c)
	raw := o.aRotation(t, change)
	first := askTheDeviceToAdd(t, r, "tok", raw, 1, cs)
	if first.code != http.StatusOK {
		t.Fatalf("the rotation was not signed: %d %s", first.code, first.body)
	}
	again := askTheDeviceToAdd(t, r, "tok", raw, 1, cs)
	if again.code != http.StatusOK || string(again.sig) != string(first.sig) || again.at != first.at {
		t.Fatalf("the same rotation, asked again, was not signed again the same way: %d %s", again.code, again.body)
	}
	change.nt = `[["1","1"],["1","1"]]`
	if a := askTheDeviceToAdd(t, r, "tok", o.aRotation(t, change), 2, cs); a.code != http.StatusConflict {
		t.Fatalf("a second, different rotation at the same place was answered %d (%s), want 409", a.code, a.body)
	}
}

// A rotation goes where the organisation's key history ends, as this device
// reads it and the history's witness holds it, not where the organisation says
// it does.
func TestADeviceSignsOnlyARotationThatFollowsTheOrganisationsLog(t *testing.T) {
	d := aCeremonyDeviceOf(t)
	in, _ := d.s.recallRedeemedInvite("tok")
	_, elsewhere := d.rotation(t, d.org.aid, 1, d.org.icpSAID, d.pub(t, 9))
	afterUnheld, _ := d.rotation(t, d.org.aid, 1, elsewhere, d.pub(t, 0))
	pastTheEnd, _ := d.rotation(t, d.org.aid, 2, d.org.icpSAID, d.pub(t, 0))
	for name, raw := range map[string][]byte{
		"after an event the history does not hold": afterUnheld,
		"past the end of the history":              pastTheEnd,
	} {
		ev, _ := keri.ParseEvent(raw)
		if _, why, code := d.s.followsTheOrganisationsLog(in, ev); code != http.StatusConflict {
			t.Errorf("%s: answered %d (%s), want 409", name, code, why)
		}
	}
	atTheEnd, _ := d.rotation(t, d.org.aid, 1, d.org.icpSAID, d.pub(t, 0))
	ev, _ := keri.ParseEvent(atTheEnd)
	if records, why, _ := d.s.followsTheOrganisationsLog(in, ev); why != "" || len(records) != 1 {
		t.Fatalf("a rotation at the end of the history was not placed: %s (%d records)", why, len(records))
	}
}

// An organisation that shows its owners a shortened history (an event its
// witness holds, left out) is caught by the witness, and nothing is signed.
func TestADeviceIsNotShownAShortenedHistory(t *testing.T) {
	d := aCeremonyDeviceOf(t)
	in, _ := d.s.recallRedeemedInvite("tok")
	p1, _ := d.org.signers[1].PublicKey()
	p2, _ := d.org.signers[2].PublicKey()
	rot, err := d.org.eng.Rotate(drivers.RotationRequest{Name: d.org.name, NewPublicKey: p1, NewNextPublicKey: p2})
	if err != nil {
		t.Fatal(err)
	}
	held, _ := base64.StdEncoding.DecodeString(rot.RawBytesB64)
	if err := d.witness.takes(t, d.org.aid, held, sign(t, d.org.signers[1], held)); err != nil {
		t.Fatal(err)
	}
	// The organisation's address still serves only the inception.
	raw, _ := d.rotation(t, d.org.aid, 1, d.org.icpSAID, d.pub(t, 0))
	ev, _ := keri.ParseEvent(raw)
	if _, why, code := d.s.followsTheOrganisationsLog(in, ev); code != http.StatusConflict || !strings.Contains(why, "witnesses") {
		t.Fatalf("a rotation on a shortened history was answered %d (%s), want a 409 from the witness", code, why)
	}
}

// An organisation holds its own keys, so it can write a branch of its history
// that cuts every witness and show its owners that instead. A history that
// named witnesses and names none now has nobody to confirm it, and nothing is
// signed onto it.
func TestADeviceSignsNothingOntoAHistoryThatCutItsWitnesses(t *testing.T) {
	d := aCeremonyDeviceOf(t)
	in, _ := d.s.recallRedeemedInvite("tok")
	cut, sig := d.org.rotateCutting(t, d.witness.witnessKey)
	cutEv, err := keri.ParseEvent(cut)
	if err != nil {
		t.Fatal(err)
	}
	d.served = append(d.served, map[string]interface{}{
		"raw_bytes_b64":  base64.StdEncoding.EncodeToString(cut),
		"cesr_signature": sig,
	})
	raw, _ := d.rotation(t, d.org.aid, 2, cutEv.SAID, d.pub(t, 0))
	ev, _ := keri.ParseEvent(raw)
	if _, why, code := d.s.followsTheOrganisationsLog(in, ev); code != http.StatusConflict || !strings.Contains(why, "names no witnesses now") {
		t.Fatalf("a rotation onto a history that cut its witnesses was answered %d (%s), want 409", code, why)
	}
}

// An invitation the organisation did not take into a ceremony is not one this
// device signs rotations for.
func TestAnInviteThatIsNotACeremonyIsNotSignedFor(t *testing.T) {
	app := newInvitingApp(t)
	s := redeemedAgent(t, app)
	s.redeemedInvites.remember("plain", redeemedInvite{base: app.URL, siteAID: "EORGAID"})
	r := chi.NewRouter()
	s.mountCeremonySigningRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature",
		strings.NewReader(`{"invite_token":"plain","generation":0,"raw_b64":"AAAA"}`)))
	if w.Code != http.StatusNotFound {
		t.Fatalf("a plain invite was signed for: %d", w.Code)
	}
}

// A phone's Identity Agent that restarts while an ownership change waits for
// its signature can still make it: the invitation, the owner identity it was
// accepted as, and what it signed were kept on disk. Without that the
// organisation's owners could not finish the change.
func TestAnAgentThatRestartedStillSignsTheRotation(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 90, 20)
	cs := []anIncomingOwner{o.bindingOf(t, c)}
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, o.bringingIn(t, c))
	_, founder1, _, _ := o.theFoundersKeys(t, 1)

	o.owner.redeemedInvites = redeemedInviteBook{} // the Identity Agent was restarted
	first := askTheDeviceToAdd(t, r, "tok", raw, 1, cs)
	if !first.signedWith(founder1, raw) {
		t.Fatalf("after a restart the rotation was not signed: %d %s", first.code, first.body)
	}
	o.owner.redeemedInvites = redeemedInviteBook{} // and again, after signing
	if again := askTheDeviceToAdd(t, r, "tok", raw, 1, cs); !again.signedWith(founder1, raw) || again.at != first.at {
		t.Fatalf("after a restart the signed rotation was not signed again at the same place: %d %s", again.code, again.body)
	}
	// An invitation that was never into a ceremony is not kept, so it is not
	// there to be signed for after a restart either.
	o.owner.redeemedInvites = redeemedInviteBook{}
	if a := askTheDevice(t, r, "never", raw, 1); a.code != http.StatusNotFound {
		t.Fatalf("an invitation nobody redeemed was signed for: %d", a.code)
	}
}
