package server

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/login"
)

// An owner's device signs a rotation that brings an owner in only for the
// owners its person agreed to add, and only with the keys each one's own
// identity signed for when they accepted (rule 6). These ask the founding
// owner's real phone, which reads the organisation's log from the address it
// serves and checks it with the witness the log names.

// aProvenPerson is somebody to bring in whose owner identity is real, an
// inception their device signed (made from b), with owner keys of their own
// (from seedBase). It answers their identifier.
func (o *anOrganisation) aProvenPerson(t *testing.T, b byte, seedBase int) string {
	t.Helper()
	id := aPairwiseIdentityFrom(t, b)
	o.people[id.aid] = signerSeeds(6, seedBase)
	o.ids[id.aid] = id
	return id.aid
}

// bindingOf is the proof aid's device gives when it accepts: its identity's
// signature over the statement binding the owner key it reveals next and the
// pair after it to the organisation, at its newest establishment event, with
// the comparison code its person confirmed.
func (o *anOrganisation) bindingOf(t *testing.T, aid string) anIncomingOwner {
	t.Helper()
	return o.bindingFor(t, aid, o.people[aid][o.next[aid]].key(), o.people[aid][o.next[aid]+1], o.thePlaceOfTheNextChange(t))
}

// thePlaceOfTheNextChange is the organisation and its newest establishment
// event, where an owner brought in now binds their keys.
func (o *anOrganisation) thePlaceOfTheNextChange(t *testing.T) aBindingPlace {
	t.Helper()
	kel, err := o.m.KeriDriver.GetKel(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	var at aBindingPlace
	for _, f := range kel.KEL {
		switch f["t"] {
		case "icp", "rot", "dip", "drt":
			sn, err := strconv.ParseUint(fmt.Sprint(f["s"]), 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			at = aBindingPlace{Organisation: o.a.MachineAID, PriorSAID: fmt.Sprint(f["d"]), PriorSN: sn, Ceremony: o.theCeremonyUnderWay()}
		}
	}
	if at.PriorSAID == "" {
		t.Fatal("the organisation's log holds no establishment event")
	}
	return at
}

// bindingFor is aid's identity binding key, and next as its next key, to the
// organisation at at, confirmed by its code.
func (o *anOrganisation) bindingFor(t *testing.T, aid, key string, next aSigner, at aBindingPlace) anIncomingOwner {
	t.Helper()
	id, ok := o.ids[aid]
	if !ok {
		t.Fatalf("%s is not a proven person", aid)
	}
	d, err := keri.NextDigest(next.key())
	if err != nil {
		t.Fatal(err)
	}
	statement, err := anOwnersBindingStatement{Organisation: at.Organisation, PriorSAID: at.PriorSAID, PriorSN: at.PriorSN,
		OwnerAID: aid, OwnerKey: key, OwnerNextDigest: d, OwnerNextPostQuantumDigest: postQuantumOf(t, next), Name: "Carol",
		Ceremony: at.Ceremony}.text()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(statement), id.seed)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range o.people[aid] {
		if k.key() == key {
			incomingOwnersKeys.Store(key, k)
		}
	}
	return anIncomingOwner{AID: aid, anOwnersBinding: anOwnersBinding{Statement: string(statement), Signature: sig, KEL: id.kel},
		ComparedCode: theComparisonCode(statement)}
}

// aTestCeremony is the ceremony the invitations of these tests name where
// the organisation has started none.
const aTestCeremony = "a-ceremony"

// theCeremonyUnderWay is the ceremony the organisation has under way, or
// aTestCeremony where it has none.
func (o *anOrganisation) theCeremonyUnderWay() string {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	if c, err := o.m.loadCeremony(); err == nil && c != nil && c.ID != "" {
		return c.ID
	}
	return aTestCeremony
}

// incomingOwnersKeys holds, by key, the signer of each key an owner brought
// in bound (bindingFor), so a test can hand in that owner's signature over a
// rotation as their own device would (theyHaveSigned).
var incomingOwnersKeys sync.Map

// theyHaveSigned is added with each owner's own signature over raw, at the
// place raw lists the key their statement bound, where the owner has none:
// what the terms serve once each owner brought in has signed, before an
// owner named now signs.
func theyHaveSigned(t *testing.T, raw []byte, added []anIncomingOwner) []anIncomingOwner {
	t.Helper()
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return added
	}
	out := append([]anIncomingOwner(nil), added...)
	for i, a := range out {
		st, err := readTheBindingStatement(a.Statement)
		if a.RotationSignature != "" || err != nil {
			continue
		}
		k, ok := incomingOwnersKeys.Load(st.OwnerKey)
		if !ok {
			continue
		}
		for j, key := range ev.Keys {
			if key == st.OwnerKey {
				out[i].RotationSignature = k.(aSigner).at(t, raw, j, -1)
			}
		}
	}
	return out
}

// The organisation's Identity Agent lists, at the place of an owner it brings
// in, keys it holds itself. The owner's own identity signed for other keys,
// so the founding owner's device does not sign: had it signed, the machine
// would hold an owner's place, and at 1 of 2 meet the next threshold alone.
func TestAnOwnerBroughtInIsListedOnlyWithTheKeysTheirIdentitySignedFor(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 81, 20)
	o.aPerson(deviceA, 40) // stands for keys the machine holds
	machine := o.theMachinesKey(t)
	r := o.theFoundersDevice(t, "tok")
	honest := o.bringingIn(t, c)
	cs := o.bindingOf(t, c)

	theMachines := honest
	theMachines.keys = []string{honest.keys[0], honest.keys[1], o.people[deviceA][0].key()}
	theMachines.next = append(o.founderPair(t, 2), o.pairOf(t, deviceA, 1)...)
	theMachinesPair := honest
	theMachinesPair.next = append(o.founderPair(t, 2), o.pairOf(t, deviceA, 1)...)
	// A hand-over lists no machine key: the machine's key in force is listed
	// at C's place instead. Rule 6 refuses any hand-over first until a
	// handed-over organisation can rotate again; this checks the refusal that
	// still holds once one can.
	aHandOverMayStart(t)
	theMachinesKey := honest
	theMachinesKey.keys, theMachinesKey.kt = []string{honest.keys[1], machine}, `"1"`
	notSignedByC := cs
	notSignedByC.Signature = o.bindingFor(t, c, o.people[c][0].key(), o.people[deviceA][1], o.thePlaceOfTheNextChange(t)).Signature

	for name, tc := range map[string]struct {
		change aChange
		added  anIncomingOwner
		want   string
	}{
		"C's place holding the machine's own key and pair": {theMachines, cs, "other than the ones that identity signed for"},
		"C's key with the machine's pair":                  {theMachinesPair, cs, "other than the ones that identity signed for"},
		"C's identity signing for the machine's key": {theMachinesKey,
			o.bindingFor(t, c, machine, o.people[c][1], o.thePlaceOfTheNextChange(t)), "machine's key as the key of"},
		"a proof C's identity did not sign": {honest, notSignedByC, "did not sign"},
	} {
		raw := o.aRotation(t, tc.change)
		if a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{tc.added}); a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}

	raw := o.aRotation(t, honest)
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{cs}); !a.signedWith(founder1, raw) {
		t.Fatalf("C brought in with the keys their identity signed for was not signed: %d %s", a.code, a.body)
	}
}

// The organisation's Identity Agent brings in an owner besides the one the
// person agreed to add. The device signs only a rotation that adds exactly
// the owners agreed: not one more, and not one fewer.
func TestAnOwnersDeviceBringsInOnlyTheOwnersItsPersonAgreedTo(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 82, 20)
	extra := o.aProvenPerson(t, 83, 40)
	machine := o.theMachinesKey(t)
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	r := o.theFoundersDevice(t, "tok")
	both := aChange{keys: []string{machine, founder1, o.people[c][0].key(), o.people[extra][0].key()},
		kt: `["1","0","0","0"]`, next: append(append(o.founderPair(t, 2), o.pairOf(t, c, 1)...), o.pairOf(t, extra, 1)...),
		nt:     `[{"1":["1","1"]},{"1":["1","1"]},{"1":["1","1"]}]`,
		owners: []string{o.a.OwnerAID, c, extra}}
	cs, extras := o.bindingOf(t, c), o.bindingOf(t, extra)

	for name, tc := range map[string]struct {
		change aChange
		added  []anIncomingOwner
		want   string
	}{
		"an owner nobody agreed to, beside C":     {both, []anIncomingOwner{cs}, "did not agree to add"},
		"an owner agreed to and left out":         {o.bringingIn(t, c), []anIncomingOwner{cs, extras}, "does not bring in"},
		"an owner brought in with nothing agreed": {o.bringingIn(t, c), nil, "did not agree to add"},
		"one owner agreed to twice":               {o.bringingIn(t, c), []anIncomingOwner{cs, cs}, "twice"},
	} {
		raw := o.aRotation(t, tc.change)
		if a := askTheDeviceToAdd(t, r, "tok", raw, 1, tc.added); a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}

	raw := o.aRotation(t, both)
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{cs, extras}); !a.signedWith(founder1, raw) {
		t.Fatalf("both owners, as agreed, were not signed in: %d %s", a.code, a.body)
	}
}

// A binding C's identity signed for another organisation, or for a change
// from another event of this organisation's log (another ceremony, say one
// from which C was later removed), is refused: C agreed to that change, not
// this one.
func TestABindingFromAnotherCeremonyIsRefused(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 84, 20)
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, o.bringingIn(t, c))
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	here := o.thePlaceOfTheNextChange(t)
	key, next := o.people[c][0].key(), o.people[c][1]

	elsewhere := here
	elsewhere.Organisation = deviceA // another organisation's identifier
	before := here
	before.PriorSAID = theComparisonCodeTestDigest
	later := here
	later.PriorSN++
	for name, tc := range map[string]struct {
		at   aBindingPlace
		want string
	}{
		"another organisation":                     {elsewhere, "another organisation"},
		"another event of this organisation's log": {before, "another event"},
		"another place in this organisation's log": {later, "another event"},
	} {
		a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{o.bindingFor(t, c, key, next, tc.at)})
		if a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) || a.signedWith(founder1, raw) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{o.bindingFor(t, c, key, next, here)}); !a.signedWith(founder1, raw) {
		t.Fatalf("C bound to this change was not signed in: %d %s", a.code, a.body)
	}
}

// theComparisonCodeTestDigest stands for the digest of an event this
// organisation's log does not hold.
const theComparisonCodeTestDigest = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

// The device signs nobody in whose comparison code its person did not
// confirm, or confirmed for another statement: an identity the organisation
// made itself and accepted an invitation as has a statement of its own, whose
// code is not the one the real person's phone shows.
func TestAnOwnerIsBroughtInOnlyWhereTheirCodeWasConfirmed(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 85, 20)
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, o.bringingIn(t, c))
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	cs := o.bindingOf(t, c)

	unconfirmed, otherCode := cs, cs
	unconfirmed.ComparedCode = ""
	otherCode.ComparedCode = theComparisonCode([]byte("the statement the real person's phone made"))
	for name, tc := range map[string]struct {
		added anIncomingOwner
		want  string
	}{
		"no code confirmed":                  {unconfirmed, "was not confirmed"},
		"the code of another statement held": {otherCode, "is not the code of the statement"},
	} {
		a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{tc.added})
		if a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) || a.signedWith(founder1, raw) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}
	if a := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{cs}); !a.signedWith(founder1, raw) {
		t.Fatalf("C, whose code was confirmed, was not signed in: %d %s", a.code, a.body)
	}
}

// The code is 20 digits in five groups of four, the same for the same
// statement and different for another.
func TestTheComparisonCodeIsTwentyDigitsOfTheStatement(t *testing.T) {
	a, b := theComparisonCode([]byte(`{"role":"x"}`)), theComparisonCode([]byte(`{"role":"y"}`))
	if !regexp.MustCompile(`^\d{4} \d{4} \d{4} \d{4} \d{4}$`).MatchString(a) {
		t.Fatalf("the code %q is not five groups of four digits", a)
	}
	// ADR-087 rule 6 states this value, so any other implementation of the
	// code can be held to it. The front ends show the code this core works
	// out and never work it out themselves.
	if a != "6926 7008 8939 6338 7290" || a == b {
		t.Fatalf("the code does not follow the statement: %q, %q", a, b)
	}
}

// Before its person agrees, the device says what it makes of each owner
// brought in: the name their statement carries once its signature is
// checked, and the code to compare. A statement that does not hold gets no
// name. The terms serve the label typed when the ceremony started apart from
// any name.
func TestTheDeviceShowsANameOnlyFromAStatementThatHolds(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 87, 20)
	r := o.theFoundersDevice(t, "tok")
	cs := o.bindingOf(t, c)
	forged := cs // C's signature over another statement
	forged.Signature = o.bindingFor(t, c, o.people[c][0].key(), o.people[c][3], o.thePlaceOfTheNextChange(t)).Signature

	b, _ := json.Marshal(map[string]any{"invite_token": "tok", "added": []anIncomingOwner{cs, forged}})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-incoming-owners", strings.NewReader(string(b))))
	var out struct {
		Owners []struct{ AID, Name, Code, Refused string } `json:"owners"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out.Owners) != 2 {
		t.Fatalf("the device did not say what it makes of the owners brought in: %d %s", w.Code, w.Body)
	}
	if got := out.Owners[0]; got.Name != "Carol" || got.Code != cs.ComparedCode || got.Refused != "" {
		t.Fatalf("an owner whose statement holds: %+v", got)
	}
	if got := out.Owners[1]; got.Name != "" || got.Code != "" || !strings.Contains(got.Refused, "did not sign") {
		t.Fatalf("an owner whose statement does not hold was given a name or a code: %+v", got)
	}

	// The terms: the label typed for C is not served as C's name.
	o2 := aFoundedOrganisation(t)
	c2 := o2.aProvenPerson(t, 88, 20)
	_, started, body := o2.start(t, `{"invite":["Typed Label"],"threshold":1}`)
	if started == nil {
		t.Fatal(body)
	}
	them := tokenOf(t, started, "Typed Label")
	o2.founderAccepts(t, tokenOf(t, started, o2.a.OwnerAID))
	o2.personAccepts(t, c2, them)
	o2.m.completeCeremonyIfReady(o2.ceremony(t))
	_, terms := o2.terms(t, them)
	owners, _ := terms["owners"].([]any)
	in, _ := owners[len(owners)-1].(map[string]any)
	if in["name"] != "" || in["label"] != "Typed Label" {
		t.Fatalf("the owner brought in is served as name %q, label %q", in["name"], in["label"])
	}
}

// The terms of a ceremony name no invitation code, spent or not: each owner
// brought in is served with their binding statement, which names none. And a
// signature handed in through one owner's invitation is that owner's: one
// owner's signature handed in through another's invitation is refused, so the
// ceremony never shows the second as having signed.
func TestAnInvitationCarriesOnlyItsOwnOwnersSignature(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 89, 20)
	d := o.aProvenPerson(t, 90, 40)
	_, started, body := o.start(t, `{"invite":["C","D"],"threshold":1}`)
	if started == nil {
		t.Fatal(body)
	}
	founder, cTok, dTok := tokenOf(t, started, o.a.OwnerAID), tokenOf(t, started, "C"), tokenOf(t, started, "D")
	o.founderAccepts(t, founder)
	o.personAccepts(t, c, cTok)
	o.personAccepts(t, d, dTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))

	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/signer/invites/"+dTok+"/ceremony-terms", nil))
	for _, tok := range []string{founder, cTok, dTok} {
		if strings.Contains(rec.Body.String(), tok) {
			t.Fatalf("the terms name an invitation code: %s", rec.Body)
		}
	}

	if code, out := o.personSigns(t, d, cTok, -1); code != http.StatusConflict {
		t.Fatalf("D's signature handed in through C's invitation: %d %v", code, out)
	}
	for _, inv := range o.ceremony(t).Invited {
		if inv.SignedStage != "" {
			t.Fatalf("%s is recorded as having signed", inv.Name)
		}
	}
	if code, out := o.personSigns(t, d, dTok, -1); code != http.StatusAccepted {
		t.Fatalf("D's signature through D's own invitation: %d %v", code, out)
	}
}

// The organisation's Identity Agent refuses an acceptance whose binding
// statement binds the owner keys to another organisation, to another event
// of its log, or binds other keys than the ones given, so the person learns
// at once rather than every owner at signing.
func TestTheOrganisationRefusesABindingThatDoesNotBindTheKeysGiven(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 91, 20)
	_, started, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if started == nil {
		t.Fatal(body)
	}
	tok := tokenOf(t, started, "C")
	k := o.people[c]
	here := o.thePlaceOfTheNextChange(t)
	elsewhere, before, abandoned := here, here, here
	elsewhere.Organisation = theComparisonCodeTestDigest
	before.PriorSAID = theComparisonCodeTestDigest
	abandoned.Ceremony = "an-abandoned-ceremony"
	for name, tc := range map[string]struct {
		b    anIncomingOwner
		want string
	}{
		"another organisation":           {o.bindingFor(t, c, k[0].key(), k[1], elsewhere), "another organisation"},
		"another event of its log":       {o.bindingFor(t, c, k[0].key(), k[1], before), "another event"},
		"other keys than the ones given": {o.bindingFor(t, c, k[2].key(), k[1], here), "other owner keys"},
		"another ceremony":               {o.bindingFor(t, c, k[0].key(), k[1], abandoned), "another ceremony"},
	} {
		_, _, err := o.m.recordAcceptance(tok, c, k[0].key(), k[1].key(),
			CeremonyExtras{NextPostQuantumDigest: postQuantumOf(t, k[1]), Binding: &tc.b.anOwnersBinding})
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want a refusal saying %q", name, err, tc.want)
		}
	}
	own := o.bindingFor(t, c, k[0].key(), k[1], here)
	if _, _, err := o.m.recordAcceptance(tok, c, k[0].key(), k[1].key(), CeremonyExtras{NextPostQuantumDigest: postQuantumOf(t, k[1]),
		Binding: &own.anOwnersBinding}); err != nil {
		t.Fatalf("C's own binding was refused: %v", err)
	}
}

// An owner named now signs a rotation that brings somebody in only once that
// owner's own signature over the exact rotation is present and verifies: the
// person brought in agrees to the change with their key before anybody named
// now can make it. Missing, made over another event, or at another place, the
// founding owner's device refuses; given, it signs. Fails with the
// check switched off: an owner named now is signed for on the binding
// statement alone, without having signed the change.
func TestAnOwnerNamedNowSignsOnlyAfterEachOwnerBroughtInHasSigned(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 83, 20)
	r := o.theFoundersDevice(t, "tok")
	change := o.bringingIn(t, c)
	raw := o.aRotation(t, change)
	cs := o.bindingOf(t, c)
	other := change
	other.nt = `[["1","1"],["1","1"]]`
	signedOverAnother := theyHaveSigned(t, o.aRotation(t, other), []anIncomingOwner{cs})[0]
	atAnotherPlace := cs
	atAnotherPlace.RotationSignature = o.people[c][0].at(t, raw, 1, -1)
	for name, a := range map[string]anIncomingOwner{
		"no signature":                   cs,
		"a signature over another event": signedOverAnother,
		"a signature at another place":   atAnotherPlace,
	} {
		if got := askTheDeviceToAddAsGiven(t, r, "tok", raw, 1, []anIncomingOwner{a}); got.code != http.StatusConflict {
			t.Fatalf("%s: the founding owner's device answered %d (%s), want 409", name, got.code, got.body)
		}
	}
	if got := askTheDeviceToAddAsGiven(t, r, "tok", raw, 1, theyHaveSigned(t, raw, []anIncomingOwner{cs})); got.code != http.StatusOK {
		t.Fatalf("with the signature of the owner brought in, the founding owner's device answered %d (%s)", got.code, got.body)
	}
}

// A binding statement names the ceremony the invitation its person accepted
// named. One made in a ceremony that was abandoned, from the same
// establishment event, is not taken in the next: the founding owner's device,
// whose own invitation names the next ceremony, neither shows that owner as
// checked nor signs them in. Fails with the ceremony left out of the
// statement: it counts again in a change its person has not accepted.
func TestAStatementFromAnAbandonedCeremonyIsRefused(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 85, 20)
	r := o.theFoundersDevice(t, "tok")
	change := o.bringingIn(t, c)
	raw := o.aRotation(t, change)
	at := o.thePlaceOfTheNextChange(t)
	at.Ceremony = "an-abandoned-ceremony"
	k := o.people[c]
	fromBefore := o.bindingFor(t, c, k[0].key(), k[1], at)
	if got := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{fromBefore}); got.code != http.StatusConflict ||
		!strings.Contains(got.body, "another ceremony") {
		t.Fatalf("a statement from another ceremony was answered %d (%s), want 409 naming the ceremony", got.code, got.body)
	}
	b, _ := json.Marshal(map[string]any{"invite_token": "tok", "added": []anIncomingOwner{fromBefore}})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-incoming-owners", strings.NewReader(string(b))))
	if !strings.Contains(w.Body.String(), "another ceremony") {
		t.Fatalf("the owner from another ceremony was shown as checked: %d %s", w.Code, w.Body.String())
	}
	if got := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{o.bindingOf(t, c)}); got.code != http.StatusOK {
		t.Fatalf("the statement made in this ceremony was answered %d (%s)", got.code, got.body)
	}
}

// The comparison code a device shows, and the one its person must confirm,
// is worked out on the device from the statement whose signature it checked,
// never taken from what the organisation serves. An organisation that serves
// a code of its own beside the statement changes neither: the device answers
// the statement's code, and signs nobody in whose confirmed code is the
// organisation's instead.
func TestTheComparisonCodeIsTheDevicesOwnNeverTheOrganisations(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 87, 20)
	r := o.theFoundersDevice(t, "tok")
	raw := o.aRotation(t, o.bringingIn(t, c))
	honest := o.bindingOf(t, c)
	served := "0000 0000 0000 0000 0001"
	if served == honest.ComparedCode {
		t.Fatal("the code served must differ from the statement's")
	}
	b, _ := json.Marshal(map[string]any{"invite_token": "tok", "added": []map[string]any{{
		"aid": c, "statement": honest.Statement, "signature": honest.Signature, "kel": honest.KEL, "code": served}}})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-incoming-owners", strings.NewReader(string(b))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"code":"`+honest.ComparedCode+`"`) ||
		strings.Contains(w.Body.String(), served) {
		t.Fatalf("the device did not answer the code of the statement it checked: %d %s", w.Code, w.Body.String())
	}
	confirmedTheServed := honest
	confirmedTheServed.ComparedCode = served
	if got := askTheDeviceToAdd(t, r, "tok", raw, 1, []anIncomingOwner{confirmedTheServed}); got.code != http.StatusConflict {
		t.Fatalf("an owner whose confirmed code is the organisation's was answered %d (%s), want 409", got.code, got.body)
	}
}

// An identity's genuine statement, offered as the proof for another identity,
// proves nothing for that other identity.
func TestAStatementSignedForOneIdentityIsNoProofForAnother(t *testing.T) {
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 88, 20)
	d := o.aProvenPerson(t, 86, 40)
	theirs := o.bindingOf(t, c)
	if _, why := o.owner.whatAnIdentitySigned(d, theirs.anOwnersBinding); !strings.Contains(why, "signed for another identity") {
		t.Fatalf("C's statement offered for D was answered %q", why)
	}
	if _, why := o.owner.whatAnIdentitySigned(c, theirs.anOwnersBinding); why != "" {
		t.Fatalf("C's statement offered for C was refused: %s", why)
	}
}

// Each group of the code is four digits, a group under 1000 written with
// leading zeros, so the two people compare the same twenty digits.
func TestEveryGroupOfTheComparisonCodeIsFourDigits(t *testing.T) {
	for i := 0; i < 5000; i++ {
		statement := []byte(fmt.Sprintf(`{"n":"%d"}`, i))
		sum := sha256.Sum256(statement)
		if binary.BigEndian.Uint32(sum[0:4])%10000 >= 1000 {
			continue
		}
		code := theComparisonCode(statement)
		if !strings.HasPrefix(code, "0") || len(code) != 24 {
			t.Fatalf("a first group under 1000 is not written with a leading zero: %q", code)
		}
		return
	}
	t.Fatal("no statement with a first group under 1000 was found")
}

// The worked example the decision record gives for the comparison code is the
// code this device works out, all five groups: implementations agree on the
// digest-to-digits step by checking against it. The example is read from the
// record itself, so the two cannot drift apart.
func TestTheComparisonCodesWorkedExampleIsTheCodeWorkedOut(t *testing.T) {
	if got := theComparisonCode([]byte(`{"role":"x"}`)); got != "6926 7008 8939 6338 7290" {
		t.Fatalf(`the code for {"role":"x"} is %q, want "6926 7008 8939 6338 7290"`, got)
	}
	adr, err := os.ReadFile("../../docs/adr/087-an-owners-key-log-anchors-the-identity-agent-it-founds.md")
	if err != nil {
		t.Fatal(err)
	}
	example := regexp.MustCompile("`(\\d{4} \\d{4} \\d{4} \\d{4} \\d{4})` for the text `([^`]+)`").FindSubmatch(adr)
	if example == nil {
		t.Fatal("the decision record gives no worked example of the comparison code")
	}
	if got := theComparisonCode(example[2]); got != string(example[1]) {
		t.Fatalf("the decision record gives %q for %s, and the code worked out is %q", example[1], example[2], got)
	}
}
