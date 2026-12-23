package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/recovery"
	"identity-agent-core/store"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// An ownership ceremony on an organisation founded by the exchange: the
// machine's key first, then one key per owner (ADR-087 Amendment 6). The
// founding owner's keys are the ones their phone makes (ownerKeyAt); a person
// brought in is a test double with keys of its own.

// Two owner identifiers for people brought in: test doubles, never derived.
const (
	deviceA = "EDeviceAPairwiseAID0000000000000000000000000"
	deviceC = "EDeviceCPairwiseAID0000000000000000000000000"
)

// anOrganisation is a founded machine, its founding owner's phone, and the
// routes an owner's device reaches the ceremony through.
type anOrganisation struct {
	m     *foundingMachine
	owner *CoreServer
	a     store.FoundingAttempt
	r     chi.Router
	// people brought in, by owner identifier: their keys, generation by
	// generation, and the generation each will reveal next.
	people map[string][]aSigner
	next   map[string]int
	// ids are the owner identities of people brought in who prove the keys
	// they give (aProvenPerson): a real inception their device signed.
	ids map[string]aPairwiseIdentity
	// gives is, by owner identifier, the backup key each gives when they
	// accept. An owner with none here gives none.
	gives map[string]*anOwnersBackupKey
	// founderNext is the generation of the founding owner's key the newest
	// establishment event commits to.
	founderNext uint32
}

func aFoundedOrganisation(t *testing.T) *anOrganisation {
	t.Helper()
	m, owner, a, _ := anHonestFounding(t)
	if err := m.initAssetHandler(); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Get("/api/signer/invites/{token}/ceremony-event", m.handleCeremonyEvent)
	r.Post("/api/signer/invites/{token}/ceremony-signature", m.handleCeremonySignature)
	r.Get("/api/signer/invites/{token}/ceremony-terms", m.handleCeremonyTerms)
	return &anOrganisation{m: m, owner: owner, a: a, r: r, founderNext: 1,
		people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
}

// aPerson is somebody to bring in, with keys of their own.
func (o *anOrganisation) aPerson(aid string, seedBase int) {
	o.people[aid] = signerSeeds(6, seedBase)
}

// start asks the machine for a ceremony, as the local owner does.
func (o *anOrganisation) start(t *testing.T, body string) (int, *OwnerCeremony, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	o.m.handleStartCeremony(rec, httptest.NewRequest(http.MethodPost, "/owners/ceremony", strings.NewReader(body)))
	var out struct {
		Ceremony *OwnerCeremony `json:"ceremony"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.Ceremony, rec.Body.String()
}

// tokenOf is the clear invite code the start handed out for the invitee
// named name, or for the owner aid.
// ceremonyOfAToken is, by invitation token, the ceremony tokenOf found it in:
// the ceremony the invitation's Ask names, as a phone accepting it is told.
var ceremonyOfAToken sync.Map

func tokenOf(t *testing.T, c *OwnerCeremony, who string) string {
	t.Helper()
	for _, inv := range c.Invited {
		if inv.Name == who || (inv.Existing && inv.OwnerAID == who) {
			ceremonyOfAToken.Store(inv.Token, c.ID)
			return inv.Token
		}
	}
	t.Fatalf("nobody named %s was invited: %+v", who, c.Invited)
	return ""
}

// theFoundersKeys are the founding owner's key at generation g, its public
// half, and the generation after's public key and post-quantum digest.
func (o *anOrganisation) theFoundersKeys(t *testing.T, g uint32) (ed25519.PrivateKey, string, string, string) {
	t.Helper()
	root, err := storedRootSeed(o.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	key, err := ownerKeyAt(root, o.a.OwnerAID, g)
	if err != nil {
		t.Fatal(err)
	}
	next, err := ownerKeyAt(root, o.a.OwnerAID, g+1)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ownerCommitmentAt(root, o.a.OwnerAID, g+1)
	if err != nil {
		t.Fatal(err)
	}
	return key, iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)), iacrypto.VerkeyQB64(next.Public().(ed25519.PublicKey)), c.PostQuantum
}

// founderAccepts accepts the founding owner's invite as their phone would:
// as the owner identity the log names, revealing the key it committed to,
// with the statement binding it and the pair after it, signed by that key.
func (o *anOrganisation) founderAccepts(t *testing.T, token string) (*OwnerCeremony, bool) {
	t.Helper()
	priv, key, next, pq := o.theFoundersKeys(t, o.founderNext)
	d, err := keri.NextDigest(next)
	if err != nil {
		t.Fatal(err)
	}
	st := aRevealingOwnersStatement(t, o.a.OwnerAID, aSigner{seed: priv.Seed()}, []string{d, pq}, o.thePlaceTheCeremonyStartsFrom(t))
	c, ready, err := o.m.recordAcceptance(token, o.a.OwnerAID, key, next, CeremonyExtras{NextPostQuantumDigest: pq,
		Binding: &st.anOwnersBinding, backupKey: o.gives[o.a.OwnerAID]})
	if err != nil || c == nil {
		t.Fatalf("the founding owner could not accept: %v", err)
	}
	return c, ready
}

// thePlaceTheCeremonyStartsFrom is the organisation and the establishment
// event the ceremony under way starts from, as the machine running it holds
// the log: its own, or, for a waiting machine replacing a lost one, the log
// the owner presented.
func (o *anOrganisation) thePlaceTheCeremonyStartsFrom(t *testing.T) aBindingPlace {
	t.Helper()
	c := o.ceremony(t)
	organisation, records := o.a.MachineAID, []map[string]interface{}(nil)
	if c.Replacement != nil {
		organisation, records = c.Replacement.Organisation, c.Replacement.Base
	} else {
		records = o.m.kelToPresent(o.a.MachineAID)
	}
	_, _, newest, err := theLogOf(records)
	if err != nil {
		t.Fatal(err)
	}
	return aBindingPlace{Organisation: organisation, PriorSAID: newest.SAID, PriorSN: newest.SN, Ceremony: c.ID}
}

// personAccepts accepts for somebody brought in or named before, with the key
// at the generation they reveal next.
func (o *anOrganisation) personAccepts(t *testing.T, aid, token string) (*OwnerCeremony, bool) {
	t.Helper()
	k, g := o.people[aid], o.next[aid]
	extras := CeremonyExtras{NextPostQuantumDigest: postQuantumOf(t, k[g+1]), backupKey: o.gives[aid]}
	if _, proven := o.ids[aid]; proven {
		b := o.bindingOf(t, aid)
		extras.Binding = &b.anOwnersBinding
	}
	c, ready, err := o.m.recordAcceptance(token, aid, k[g].key(), k[g+1].key(), extras)
	if err != nil || c == nil {
		t.Fatalf("%s could not accept: %v", aid, err)
	}
	return c, ready
}

// pending is the rotation waiting for signatures.
func (o *anOrganisation) pending(t *testing.T, token string) ([]byte, *keri.Event) {
	t.Helper()
	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/signer/invites/"+token+"/ceremony-event", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("no rotation is waiting: %d %s", rec.Code, rec.Body)
	}
	var out struct {
		Raw string `json:"raw_b64"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	raw, _ := base64.StdEncoding.DecodeString(out.Raw)
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, ev
}

// signAs posts the signature of key over the rotation waiting, at its place.
func (o *anOrganisation) signAs(t *testing.T, token string, key ed25519.PrivateKey, at keri.SignaturePlace) (int, map[string]any) {
	t.Helper()
	raw, ev := o.pending(t, token)
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), at)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"d": ev.SAID, "sigs": []string{sig}})
	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/invites/"+token+"/ceremony-signature", strings.NewReader(string(body))))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// founderSigns signs as the founding owner: revealing, where they accepted,
// at the place of their digest in the event before.
func (o *anOrganisation) founderSigns(t *testing.T, token string, place int) (int, map[string]any) {
	t.Helper()
	key, pub, _, _ := o.theFoundersKeys(t, o.founderNext)
	_, ev := o.pending(t, token)
	at := slices.Index(ev.Keys, pub)
	if at < 0 {
		t.Fatalf("the rotation does not list the founding owner's key %s: %v", pub, ev.Keys)
	}
	return o.signAs(t, token, key, keri.SignaturePlace{Index: at, Ondex: 2 * place})
}

// personSigns signs as somebody brought in (at a weight-0 place, as a key in
// force) or as an owner named before (revealing, at prior place).
func (o *anOrganisation) personSigns(t *testing.T, aid, token string, priorPlace int) (int, map[string]any) {
	t.Helper()
	k := o.people[aid][o.next[aid]]
	_, ev := o.pending(t, token)
	at := slices.Index(ev.Keys, k.key())
	if at < 0 {
		t.Fatalf("the rotation does not list %s's key", aid)
	}
	place := keri.SignaturePlace{Index: at, CurrentOnly: true}
	if priorPlace >= 0 {
		place = keri.SignaturePlace{Index: at, Ondex: 2 * priorPlace}
	}
	return o.signAs(t, token, k.priv(), place)
}

// newest is the organisation's newest event as fields, and its owners read
// the one way (drivers.OwnersWithKeys).
func (o *anOrganisation) newest(t *testing.T) (map[string]json.RawMessage, []drivers.NamedOwner) {
	t.Helper()
	kel, err := o.m.KeriDriver.GetKel(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	owners, err := drivers.OwnersWithKeys(kel.KEL)
	if err != nil {
		t.Fatalf("the owners cannot be read from the log: %v", err)
	}
	events, _ := o.m.DataStore.GetEvents(o.a.MachineAID)
	var last map[string]json.RawMessage
	_ = json.Unmarshal([]byte(events[len(events)-1].EventJSON), &last)
	return last, owners
}

func (o *anOrganisation) ceremony(t *testing.T) *OwnerCeremony {
	t.Helper()
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, err := o.m.loadCeremony()
	if err != nil || c == nil {
		t.Fatal(err)
	}
	return c
}

func (k aSigner) priv() ed25519.PrivateKey { return ed25519.NewKeyFromSeed(k.seed) }

// pairOf is a person's pair at generation g: the classical digest, then
// the post-quantum one.
func (o *anOrganisation) pairOf(t *testing.T, aid string, g int) []string {
	t.Helper()
	k := o.people[aid][g]
	d, _ := keri.NextDigest(k.key())
	return []string{d, postQuantumOf(t, k)}
}

// postQuantumOf stands in for the post-quantum digest a person's device makes
// beside k: a digest, and never k's own.
func postQuantumOf(t *testing.T, k aSigner) string {
	t.Helper()
	other := append([]byte(nil), k.seed...)
	other[0] ^= 0xff
	return digestOfSeed(t, other)
}

func (o *anOrganisation) founderPair(t *testing.T, g uint32) []string {
	t.Helper()
	root, _ := storedRootSeed(o.owner.DataDir)
	defer clear(root)
	c, _ := ownerCommitmentAt(root, o.a.OwnerAID, g)
	return []string{c.Classical, c.PostQuantum}
}

// bringIn runs a whole ceremony that brings aid in at threshold, the founding
// owner taking part, and answers once it is made.
func (o *anOrganisation) bringIn(t *testing.T, aid string, threshold int) {
	t.Helper()
	code, c, body := o.start(t, `{"invite":["`+aid+`"],"threshold":`+strconv.Itoa(threshold)+`}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, aid)
	o.founderAccepts(t, founder)
	if _, ready := o.personAccepts(t, aid, them); !ready {
		t.Fatal("everybody accepted and the ceremony is not ready")
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.personSigns(t, aid, them, -1); code != http.StatusAccepted {
		t.Fatalf("%s's signature: %d %v", aid, code, out)
	}
	if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature, the last, did not make it: %d %v", code, out)
	}
	o.founderNext++
	o.next[aid]++
}

func TestAPersonIsBroughtInAndEveryOwnerSigns(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	id, _ := o.m.DataStore.GetIdentity()
	o.bringIn(t, deviceC, 1)

	ev, owners := o.newest(t)
	_, founderKey, _, _ := o.theFoundersKeys(t, 1)
	if got := stringsIn(t, ev["k"]); !slices.Equal(got, []string{id.PublicKey, founderKey, o.people[deviceC][0].key()}) {
		t.Errorf("the rotation lists %v, want the machine's key, the founder's revealed key and C's", got)
	}
	if got := string(ev["kt"]); got != `["1","0","0"]` {
		t.Errorf("kt %s", got)
	}
	want := append(o.founderPair(t, 2), o.pairOf(t, deviceC, 1)...)
	if got := stringsIn(t, ev["n"]); !slices.Equal(got, want) {
		t.Errorf("n %v, want each owner's pair and nothing else %v", got, want)
	}
	if len(owners) != 2 || owners[0].AID != o.a.OwnerAID || owners[1].AID != deviceC {
		t.Errorf("the owners read from the log are %+v", owners)
	}
	if c := o.ceremony(t); c.Status != ceremonyApplied || c.RotationSAID == "" {
		t.Errorf("the ceremony is %s: %s", c.Status, c.Detail)
	}
	if again, _ := o.m.DataStore.GetIdentity(); again.PublicKey != id.PublicKey || again.HandedOver {
		t.Errorf("the machine's key changed, or it was handed over")
	}
}

// The machine signs last: until every owner who accepted has signed, the
// rotation is not made, even when the owners who signed meet the threshold.
func TestTheRotationWaitsForEveryOwnerWhoAccepted(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	_, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
	o.founderAccepts(t, founder)
	o.personAccepts(t, deviceC, them)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.founderSigns(t, founder, 0); code != http.StatusAccepted {
		t.Fatalf("the founder's signature alone made it, before the person brought in signed: %d %v", code, out)
	}
	events, _ := o.m.DataStore.GetEvents(o.a.MachineAID)
	if len(events) != 1 {
		t.Fatalf("the log holds %d events", len(events))
	}
	if code, out := o.personSigns(t, deviceC, them, -1); code != http.StatusCreated {
		t.Fatalf("the last signature: %d %v", code, out)
	}
}

// twoOfThreeWithTheFounderCarried brings C in at 1 of 2, then A in at 2 of 3
// with C alone taking part: the founding owner is carried forward with the key
// and pair the log lists.
func (o *anOrganisation) twoOfThreeWithTheFounderCarried(t *testing.T) {
	t.Helper()
	o.aPerson(deviceC, 20)
	o.aPerson(deviceA, 30)
	o.bringIn(t, deviceC, 1)

	code, c, body := o.start(t, `{"invite":["A"],"threshold":2}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	cTok, aTok := tokenOf(t, c, deviceC), tokenOf(t, c, "A")
	o.personAccepts(t, deviceC, cTok)
	if _, ready := o.personAccepts(t, deviceA, aTok); !ready {
		t.Fatalf("C meets 1 of 2 and A accepted, and it is not ready: %v", o.ceremony(t).Outstanding())
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.personSigns(t, deviceA, aTok, -1); code != http.StatusAccepted {
		t.Fatalf("A: %d %v", code, out)
	}
	if code, out := o.personSigns(t, deviceC, cTok, 1); code != http.StatusCreated {
		t.Fatalf("C, the last: %d %v", code, out)
	}
}

func TestRule04EveryLaterEstablishmentEventHasTheSameShape(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	o.twoOfThreeWithTheFounderCarried(t)

	ev, owners := o.newest(t)
	_, founderKey, _, _ := o.theFoundersKeys(t, 1)
	wantKeys := []string{id.PublicKey, founderKey, o.people[deviceC][1].key(), o.people[deviceA][0].key()}
	if got := stringsIn(t, ev["k"]); !slices.Equal(got, wantKeys) {
		t.Errorf("k %v, want the machine's key, the founder's key in force, C's revealed key and A's", got)
	}
	if got := string(ev["kt"]); got != `["1","0","0","0"]` {
		t.Errorf("kt %s, want the machine alone to sign", got)
	}
	wantNext := append(append(o.founderPair(t, 2), o.pairOf(t, deviceC, 2)...), o.pairOf(t, deviceA, 1)...)
	if got := stringsIn(t, ev["n"]); !slices.Equal(got, wantNext) {
		t.Errorf("n %v, want the founder's pair carried, then C's new pair, then A's", got)
	}
	if got := string(ev["nt"]); got != `[{"1/2":["1","1"]},{"1/2":["1","1"]},{"1/2":["1","1"]}]` {
		t.Errorf("nt %s, want one group per owner, each 1/2", got)
	}
	gotOwners := []string{}
	for _, ow := range owners {
		gotOwners = append(gotOwners, ow.AID)
	}
	if !slices.Equal(gotOwners, []string{o.a.OwnerAID, deviceC, deviceA}) {
		t.Errorf("owners %v", gotOwners)
	}
	// No set of owners below the threshold, and no owner revealing both keys,
	// meets the next threshold.
	nt := json.RawMessage(ev["nt"])
	for name, places := range map[string][]int{"one owner, both keys": {0, 1}, "another owner, both keys": {2, 3}} {
		if met, _ := keri.SatisfiesThreshold(nt, places); met {
			t.Errorf("%s meets 2 of 3", name)
		}
	}
	if met, _ := keri.SatisfiesThreshold(nt, []int{0, 4}); !met {
		t.Error("two owners do not meet 2 of 3")
	}
}

func TestRule05ACeremonysThresholdCountsOwnersOnly(t *testing.T) {
	o := aFoundedOrganisation(t)
	// One owner and one brought in are two owners; the machine is not a third.
	for _, threshold := range []string{"3", "-1"} {
		if code, _, body := o.start(t, `{"invite":["C"],"threshold":`+threshold+`}`); code != http.StatusBadRequest {
			t.Errorf("threshold %s: %d %s", threshold, code, body)
		}
	}
	code, c, body := o.start(t, `{"invite":["C"]}`)
	if code != http.StatusOK || c.Threshold != 2 {
		t.Fatalf("an unstated threshold is every owner: %d %s", code, body)
	}
	// The machine alone never meets it: its signature on the rotation the
	// owners have not signed leaves it waiting.
	o.aPerson(deviceC, 20)
	o.founderAccepts(t, tokenOf(t, c, o.a.OwnerAID))
	o.personAccepts(t, deviceC, tokenOf(t, c, "C"))
	o.m.completeCeremonyIfReady(o.ceremony(t))
	raw, ev := o.pending(t, tokenOf(t, c, "C"))
	res, err := o.m.theMachineSignsLast(&OwnerCeremony{}, o.m.KeriDriver.(eventCommitter), raw, ev, nil)
	if err != nil || res == nil || res.Status != "waiting_for_signatures" {
		t.Fatalf("the machine's signature alone made the rotation: %+v %v", res, err)
	}
}

// At 2 of 2, one owner is not enough: the ceremony waits for the other.
func TestOneOwnerBelowTheThresholdChangesNothing(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.aPerson(deviceA, 30)
	o.bringIn(t, deviceC, 2)
	_, c, body := o.start(t, `{"invite":["A"]}`)
	if c == nil {
		t.Fatal(body)
	}
	o.personAccepts(t, deviceA, tokenOf(t, c, "A"))
	if _, ready := o.founderAccepts(t, tokenOf(t, c, o.a.OwnerAID)); ready {
		t.Fatal("one of two owners and A made it ready")
	}
	if waiting := o.ceremony(t).Outstanding(); !slices.Contains(waiting, "the owner "+deviceC) && len(waiting) != 1 {
		t.Errorf("waiting on %v, want C", waiting)
	}
}

func TestAnOwnerNamedNowAcceptsOnlyAsThemselvesWithTheKeyTheyCommittedTo(t *testing.T) {
	o := aFoundedOrganisation(t)
	_, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	founder := tokenOf(t, c, o.a.OwnerAID)
	_, g0, _, _ := o.theFoundersKeys(t, 0)
	_, g1, g2, pq := o.theFoundersKeys(t, 1)
	_, g2k, g3, pq3 := o.theFoundersKeys(t, 2)
	for name, tc := range map[string][4]string{
		"another identity":    {deviceC, g1, g2, pq},
		"the key in force":    {o.a.OwnerAID, g0, g1, pq},
		"a key after the one": {o.a.OwnerAID, g2k, g3, pq3},
		"no identity":         {"", g1, g2, pq},
	} {
		if _, _, err := o.m.recordAcceptance(founder, tc[0], tc[1], tc[2], CeremonyExtras{NextPostQuantumDigest: tc[3]}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// And nobody brought in takes the place of an owner named now.
	if _, _, err := o.m.recordAcceptance(tokenOf(t, c, "C"), o.a.OwnerAID, g1, g2, CeremonyExtras{NextPostQuantumDigest: pq}); err == nil {
		t.Error("a person brought in accepted as the founding owner")
	}
	if inv := o.ceremony(t).Invited; inv[0].Accepted() || inv[1].Accepted() {
		t.Error("a refused acceptance was recorded")
	}
}

func TestAnOwnerIsRemovedByTheOwnersWhoStay(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	id, _ := o.m.DataStore.GetIdentity()
	o.bringIn(t, deviceC, 1)

	o.removed(t, deviceC)
	ev, owners := o.newest(t)
	_, key, _, _ := o.theFoundersKeys(t, 2)
	if got := stringsIn(t, ev["k"]); !slices.Equal(got, []string{id.PublicKey, key}) {
		t.Errorf("k %v", got)
	}
	if len(owners) != 1 || owners[0].AID != o.a.OwnerAID {
		t.Errorf("owners %+v, want the founding owner alone", owners)
	}
}

// At 2 of 2 the owner who stays cannot remove the other alone: the leaving
// owner's key is not listed, so their signature cannot count.
func TestARemovalTheOwnersWhoStayCannotMeetIsRefused(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 2)
	if code, _, body := o.start(t, `{"remove":["`+deviceC+`"]}`); code != http.StatusConflict || !strings.Contains(body, "lower the threshold first") {
		t.Fatalf("%d %s", code, body)
	}
	for _, remove := range []string{`["EUnknown"]`, `["` + deviceC + `","` + deviceC + `"]`} {
		if code, _, _ := o.start(t, `{"remove":`+remove+`}`); code != http.StatusBadRequest {
			t.Errorf("remove %s: %d", remove, code)
		}
	}
	if code, _, _ := o.start(t, `{"remove":["`+deviceC+`","`+o.a.OwnerAID+`"]}`); code != http.StatusBadRequest {
		t.Errorf("every owner removed: %d", code)
	}
}

// A hand-over is one rotation the owners sign alone, listing no machine key.
func TestAHandOverIsOneRotationTheOwnersSign(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.handedOver(t, deviceC)
	ev, owners := o.newest(t)
	_, key, _, _ := o.theFoundersKeys(t, 1)
	if got := stringsIn(t, ev["k"]); !slices.Equal(got, []string{key, o.people[deviceC][0].key()}) {
		t.Errorf("k %v, want the owners' keys alone", got)
	}
	if got := string(ev["kt"]); got != `"2"` {
		t.Errorf("kt %s", got)
	}
	if len(owners) != 2 {
		t.Errorf("owners %+v", owners)
	}
	if id, _ := o.m.DataStore.GetIdentity(); !id.HandedOver {
		t.Error("the machine was not marked handed over")
	}
}

// removed runs a remove-only ceremony for aid at one of two: it invites only
// the founding owner, who signs.
func (o *anOrganisation) removed(t *testing.T, aid string) {
	t.Helper()
	code, c, body := o.start(t, `{"remove":["`+aid+`"]}`)
	if code != http.StatusOK || c.Threshold != 1 || len(c.Invited) != 1 || c.Invited[0].OwnerAID != o.a.OwnerAID {
		t.Fatalf("start: %d %s", code, body)
	}
	founder := c.Invited[0].Token
	if _, ready := o.founderAccepts(t, founder); !ready {
		t.Fatal("the founding owner meets 1 of 2 and it is not ready")
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	o.founderNext++
}

// handedOver runs a hand-over to the founding owner and aid, brought in as
// "C": one rotation the two sign, listing no machine key.
func (o *anOrganisation) handedOver(t *testing.T, aid string) {
	t.Helper()
	aHandOverMayStart(t)
	_, c, body := o.start(t, `{"invite":["C"],"hand_over":true}`)
	if c == nil {
		t.Fatal(body)
	}
	founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
	o.founderAccepts(t, founder)
	o.personAccepts(t, aid, them)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if code, out := o.personSigns(t, aid, them, -1); code != http.StatusAccepted {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
		t.Fatalf("%d %v", code, out)
	}
	o.founderNext++
}

// The terms a device is shown name every owner the rotation names, read from
// the event, and say who is carried.
func TestTheTermsNameEveryOwnerTheRotationNames(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.aPerson(deviceA, 30)
	o.bringIn(t, deviceC, 1)
	_, c, _ := o.start(t, `{"invite":["A"],"threshold":2}`)
	aTok := tokenOf(t, c, "A")
	o.personAccepts(t, deviceC, tokenOf(t, c, deviceC))
	o.personAccepts(t, deviceA, aTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/signer/invites/"+aTok+"/ceremony-terms", nil))
	var terms struct {
		MachineKey string `json:"machine_key"`
		Owners     []struct {
			AID      string   `json:"aid"`
			Key      string   `json:"key"`
			Next     []string `json:"next"`
			Existing bool     `json:"existing"`
			Carried  bool     `json:"carried"`
		} `json:"owners"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &terms); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	id, _ := o.m.DataStore.GetIdentity()
	if terms.MachineKey != id.PublicKey || len(terms.Owners) != 3 {
		t.Fatalf("%+v", terms)
	}
	f := terms.Owners[0]
	_, key, _, _ := o.theFoundersKeys(t, 1)
	if f.AID != o.a.OwnerAID || !f.Existing || !f.Carried || f.Key != key || !slices.Equal(f.Next, o.founderPair(t, 2)) {
		t.Errorf("the founding owner is shown as %+v", f)
	}
	if a := terms.Owners[2]; a.AID != deviceA || a.Existing || a.Carried {
		t.Errorf("A is shown as %+v", a)
	}
}

// A ceremony on an organisation whose keys moved after it started is not made.
func TestACeremonyStartedFromAnotherEventIsNotMade(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	_, c, _ := o.start(t, `{"invite":["C"],"threshold":1}`)
	o.founderAccepts(t, tokenOf(t, c, o.a.OwnerAID))
	o.personAccepts(t, deviceC, tokenOf(t, c, "C"))
	stale := o.ceremony(t)
	stale.From = "Enot-the-newest-event"
	if _, err := o.m.ceremonyRotation(stale); err == nil || !strings.Contains(err.Error(), "changed after this ceremony started") {
		t.Fatalf("%v", err)
	}
}

// waitingToSign starts a ceremony that brings C in at 1 of 2, both owners
// accept, and the rotation waits for their signatures. It answers the
// founding owner's code and C's.
func (o *anOrganisation) waitingToSign(t *testing.T) (founder, them string) {
	t.Helper()
	o.aPerson(deviceC, 20)
	_, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if c == nil {
		t.Fatal(body)
	}
	founder, them = tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
	o.founderAccepts(t, founder)
	o.personAccepts(t, deviceC, them)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	if got := o.ceremony(t); got.Status != ceremonySigning {
		t.Fatalf("the ceremony is %s: %s", got.Status, got.Detail)
	}
	return founder, them
}

func (o *anOrganisation) terms(t *testing.T, token string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/signer/invites/"+token+"/ceremony-terms", nil))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// A signature that is not the device's, over bytes that are not the event, or
// from somebody who holds no invite code, changes nothing.
func TestACeremonyTakesNoSignatureItCannotCheck(t *testing.T) {
	o := aFoundedOrganisation(t)
	_, them := o.waitingToSign(t)
	rec := httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/signer/invites/no-such-code/ceremony-event", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("an unknown code was offered the event: %d", rec.Code)
	}
	raw, _ := o.pending(t, them)
	sig, _ := keri.EncodeIndexedSignature(ed25519.Sign(o.people[deviceC][0].priv(), raw), keri.SignaturePlace{Index: 2, CurrentOnly: true})
	body, _ := json.Marshal(map[string]any{"d": "EWrongDigest", "sigs": []string{sig}})
	rec = httptest.NewRecorder()
	o.r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/signer/invites/"+them+"/ceremony-signature", strings.NewReader(string(body))))
	if rec.Code != http.StatusConflict {
		t.Errorf("a signature naming another event: %d", rec.Code)
	}
	// C's key at the founding owner's place.
	if code, _ := o.signAs(t, them, o.people[deviceC][0].priv(), keri.SignaturePlace{Index: 1, CurrentOnly: true}); code == http.StatusAccepted || code == http.StatusCreated {
		t.Errorf("a signature by a key that is not in the event at that place was taken: %d", code)
	}
	if c := o.ceremony(t); c.Status != ceremonySigning {
		t.Errorf("the ceremony moved to %q", c.Status)
	}
}

// A ceremony waiting for signatures can be given up on, since nothing is in
// the log until every owner who accepted has signed, and cannot be started
// over meanwhile.
func TestACeremonyWaitingForSignaturesCanBeAbandoned(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.waitingToSign(t)
	if code, _, _ := o.start(t, `{"invite":["X"]}`); code != http.StatusConflict {
		t.Errorf("a second ceremony was started while the first waits for signatures: %d", code)
	}
	rec := httptest.NewRecorder()
	o.m.handleAbandonCeremony(rec, httptest.NewRequest(http.MethodDelete, "/api/owners/ceremony", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("a ceremony waiting for signatures could not be abandoned: %d", rec.Code)
	}
	if c := o.ceremony(t); c.Status != ceremonyAbandoned {
		t.Errorf("the ceremony is %q after being abandoned", c.Status)
	}
}

// A device waiting on a ceremony is told where it has got to, but only the
// device holding one of its codes, and nothing to sign until there is something.
func TestADeviceIsToldWhereTheCeremonyHasGotTo(t *testing.T) {
	o := aFoundedOrganisation(t)
	founder, them := o.waitingToSign(t)
	if code, out := o.terms(t, them); code != 200 || out["status"] != ceremonySigning || out["stage"] != stageFirst {
		t.Fatalf("while signing: %d %v", code, out)
	}
	if _, out := o.terms(t, them); out["owners"].([]any)[1].(map[string]any)["signed"] != false {
		t.Errorf("C is shown as signed before signing: %v", out["owners"])
	}
	o.personSigns(t, deviceC, them, -1)
	if _, out := o.terms(t, founder); out["owners"].([]any)[1].(map[string]any)["signed"] != true {
		t.Errorf("C is not shown as signed after signing: %v", out["owners"])
	}
	o.founderSigns(t, founder, 0)
	code, out := o.terms(t, them)
	if code != 200 || out["status"] != ceremonyApplied || out["owners"] != nil {
		t.Fatalf("once applied: %d %v", code, out)
	}
	if code, _ := o.terms(t, "somebody-elses"); code != http.StatusNotFound {
		t.Fatalf("somebody else was told how the ceremony stands: %d", code)
	}
}

// A ceremony the owner abandons while its last acceptance is being handled stays
// abandoned: the stale record that acceptance carries is not saved over it.
func TestAnAbandonmentIsNotUndoneByALateAcceptance(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	_, c, _ := o.start(t, `{"invite":["C"],"threshold":1}`)
	o.founderAccepts(t, tokenOf(t, c, o.a.OwnerAID))
	o.personAccepts(t, deviceC, tokenOf(t, c, "C"))
	stale := o.ceremony(t)

	rec := httptest.NewRecorder()
	o.m.handleAbandonCeremony(rec, httptest.NewRequest(http.MethodDelete, "/api/owners/ceremony", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("abandon: %d", rec.Code)
	}
	o.m.completeCeremonyIfReady(stale)
	if got := o.ceremony(t); got.Status != ceremonyAbandoned || got.PendingRawB64 != "" {
		t.Fatalf("the abandoned ceremony is %q with a rotation prepared: %q", got.Status, got.PendingRawB64)
	}
}

// The fields the phone reads (packages/agent_client, the_ceremony_this_device_agreed_to.dart)
// are the ones the organisation's Identity Agent says: a field renamed here breaks a phone
// that is not in this repository to be tested, so this holds the two together
// with terms a real ceremony answered, which the phone's own test reads too.
func TestTheTermsHaveTheFieldsThePhoneReads(t *testing.T) {
	fixture, err := os.ReadFile("../../packages/agent_client/test/fixtures/an_owners_ceremony_terms.json")
	if err != nil {
		t.Fatal(err)
	}
	var want map[string]any
	if err := json.Unmarshal(fixture, &want); err != nil {
		t.Fatal(err)
	}
	// The person brought in proves their keys, as a real phone does, so the
	// terms carry the proof each existing owner's device checks.
	o := aFoundedOrganisation(t)
	c := o.aProvenPerson(t, 86, 20)
	_, started, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if started == nil {
		t.Fatal(body)
	}
	them := tokenOf(t, started, "C")
	o.founderAccepts(t, tokenOf(t, started, o.a.OwnerAID))
	o.personAccepts(t, c, them)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	_, got := o.terms(t, them)
	if os.Getenv("WRITE_CEREMONY_TERMS_FIXTURE") != "" {
		out, _ := json.MarshalIndent(got, "", "  ")
		_ = os.WriteFile("../../packages/agent_client/test/fixtures/an_owners_ceremony_terms.json", append(out, '\n'), 0o644)
		// The rotation those terms describe, which the phone's test checks
		// it would sign as each owner named.
		raw, _ := o.pending(t, them)
		event, _ := json.MarshalIndent(map[string]any{"raw_b64": base64.StdEncoding.EncodeToString(raw)}, "", "  ")
		_ = os.WriteFile("../../packages/agent_client/test/fixtures/an_owners_ceremony_event.json", append(event, '\n'), 0o644)
	}
	keys := func(m map[string]any) []string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return ks
	}
	if !slices.Equal(keys(got), keys(want)) {
		t.Errorf("the terms say %v, the phone's fixture has %v", keys(got), keys(want))
	}
	for j := range 2 {
		gotOwner := got["owners"].([]any)[j].(map[string]any)
		wantOwner := want["owners"].([]any)[j].(map[string]any)
		if !slices.Equal(keys(gotOwner), keys(wantOwner)) {
			t.Errorf("owner %d in the terms says %v, the phone's fixture has %v", j, keys(gotOwner), keys(wantOwner))
		}
	}
	if b, _ := got["owners"].([]any)[1].(map[string]any)["binding"].(map[string]any); b == nil || b["signed"] == "" {
		t.Errorf("the terms carry no proof for the owner brought in: %v", got["owners"])
	}
}

// A restore reads the witnessed log beyond its archive (keysAreThisSeeds): a
// ceremony that keeps the machine's key lists a key the machine's seed makes
// at the generation it holds, and a hand-over by the owners moved the keys
// away. Neither is duplicity.
func TestARestoreReadsACeremonyAsTheOwnersRotation(t *testing.T) {
	for name, handOver := range map[string]bool{"kept": false, "handed over": true} {
		t.Run(name, func(t *testing.T) {
			o := aFoundedOrganisation(t)
			before, _ := o.m.DataStore.GetIdentity()
			o.aPerson(deviceC, 20)
			aHandOverMayStart(t)
			_, c, body := o.start(t, `{"invite":["C"],"threshold":1,"hand_over":`+strconv.FormatBool(handOver)+`}`)
			if c == nil {
				t.Fatal(body)
			}
			founder, them := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
			o.founderAccepts(t, founder)
			o.personAccepts(t, deviceC, them)
			o.m.completeCeremonyIfReady(o.ceremony(t))
			o.personSigns(t, deviceC, them, -1)
			if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
				t.Fatalf("%d %v", code, out)
			}
			events, _ := o.m.DataStore.GetEvents(o.a.MachineAID)
			beyond := []map[string]interface{}{{"raw_bytes_b64": events[1].RawBytesB64}}
			root, err := storedRootSeed(o.m.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			err = o.m.keysAreThisSeeds(before, beyond, [][]byte{root})
			var moved *recovery.ErrKeysMovedSinceBackup
			switch {
			case !handOver && err != nil:
				t.Fatalf("a ceremony that kept the machine's key reads as %v", err)
			case handOver && !errors.As(err, &moved):
				t.Fatalf("a hand-over reads as %v, want the keys moved", err)
			}
		})
	}
}

// A ceremony's rotation is held partly signed until every owner who accepted
// has signed, and the machine then signs it last (theMachineSignsLast). The
// fully signed rotation goes to the identity's witness the moment it is
// recorded, never on a later pass: through the real routes, with a real
// witness, the witness holds it, the machine's signature with the owners',
// within a few seconds of the last owner's signature.
func TestTheWitnessHoldsACeremonysRotationOnceTheMachineSignsLast(t *testing.T) {
	var owner *CoreServer
	m, wit, _ := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	aid := m.thisIdentityAgentsIdentifier()
	x, err := owner.ownerIdentityOf(aid)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.initAssetHandler(); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Get("/api/signer/invites/{token}/ceremony-event", m.handleCeremonyEvent)
	r.Post("/api/signer/invites/{token}/ceremony-signature", m.handleCeremonySignature)
	r.Get("/api/signer/invites/{token}/ceremony-terms", m.handleCeremonyTerms)
	o := &anOrganisation{m: m, owner: owner, a: store.FoundingAttempt{MachineAID: aid, OwnerAID: x.AID},
		r: r, founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
	afterAPass(t, "the witness holds the founding", func() bool { return len(wit.holds(t, aid)) == 1 })

	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	signed := time.Now()
	for len(wit.holds(t, aid)) != 2 {
		if time.Since(signed) > 5*time.Second {
			t.Fatalf("the witness holds %d events %s after the last owner's signature, want the founding and the ceremony's rotation",
				len(wit.holds(t, aid)), time.Since(signed).Round(time.Second))
		}
		time.Sleep(20 * time.Millisecond)
	}
	held, err := wit.peer.svc.Store.GetKelEvents(aid)
	if err != nil {
		t.Fatal(err)
	}
	machineSigned := false
	for _, sig := range held[1].ControllerSignatures() {
		if at, err := keri.ParseIndexedSignature(sig); err == nil && at.At.Index == 0 {
			machineSigned = true
		}
	}
	if !machineSigned || len(held[1].ControllerSignatures()) < 2 {
		t.Fatalf("the witness holds the ceremony's rotation with signatures %v, want the machine's with the owners'",
			held[1].ControllerSignatures())
	}
}
