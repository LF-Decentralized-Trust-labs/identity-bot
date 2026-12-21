package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// An owner's device signs an organisation's rotation only when it keeps the
// rules (rule 6), checked on a real organisation founded by the exchange and
// the founding owner's real phone, which reads the organisation's log from
// the address it serves and checks it with the witness the log names.

// aDevicesAnswer is what the founding owner's phone answered when asked to
// sign.
type aDevicesAnswer struct {
	code int
	body string
	sig  []byte
	at   anOwnersSignaturePlace
	// refusal is the answer's Refusal-Code, where it gives one.
	refusal string
}

// theFoundersDevice makes the founding owner's phone one that accepted the
// invite token into a ceremony of the organisation as the owner identity its
// log names, and gives the route its front end asks for a signature on.
func (o *anOrganisation) theFoundersDevice(t *testing.T, token string) chi.Router {
	t.Helper()
	return o.theFoundersDeviceIn(t, token, o.theCeremonyUnderWay())
}

// theFoundersDeviceIn is theFoundersDevice, its invitation naming the
// ceremony ceremony: one another machine runs, as a replacement's does.
func (o *anOrganisation) theFoundersDeviceIn(t *testing.T, token, ceremony string) chi.Router {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation serves its log on this machine in the test
	aid := o.a.MachineAID
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/public/oobi/"+aid {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kel": o.m.kelToPresent(aid)})
	}))
	t.Cleanup(site.Close)
	in := redeemedInvite{base: site.URL, siteAID: aid, siteOOBI: site.URL + "/public/oobi/" + aid, ceremony: true, redeemer: o.a.OwnerAID,
		ceremonyID: ceremony}
	o.owner.redeemedInvites.remember(token, in)
	if err := o.owner.keepCeremonyInvite(token, in); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	o.owner.mountCeremonySigningRoutes(r)
	return r
}

// askTheDevice asks the phone's own Identity Agent to sign raw, as its front
// end does, with what the person agreed to.
func askTheDevice(t *testing.T, r http.Handler, token string, raw []byte, threshold int, removed ...string) aDevicesAnswer {
	t.Helper()
	return askTheDeviceToAdd(t, r, token, raw, threshold, nil, removed...)
}

// askTheDeviceToAdd is askTheDevice where the person agreed to bring in
// added, each with the proof the terms gave for them.
func askTheDeviceToAdd(t *testing.T, r http.Handler, token string, raw []byte, threshold int, added []anIncomingOwner, removed ...string) aDevicesAnswer {
	t.Helper()
	return askTheDeviceToAddAsGiven(t, r, token, raw, threshold, theyHaveSigned(t, raw, added), removed...)
}

// askTheDeviceToAddAsGiven is askTheDeviceToAdd with added sent as given,
// whether or not the owners brought in have signed.
func askTheDeviceToAddAsGiven(t *testing.T, r http.Handler, token string, raw []byte, threshold int, added []anIncomingOwner, removed ...string) aDevicesAnswer {
	t.Helper()
	return askTheDeviceAsTheTermsSay(t, r, token, raw, threshold, added, nil, removed...)
}

// askTheDeviceAsTheTermsSay is askTheDeviceToAddAsGiven with revealed as the
// statements the terms gave for the other owners named now who take part.
func askTheDeviceAsTheTermsSay(t *testing.T, r http.Handler, token string, raw []byte, threshold int, added []anIncomingOwner,
	revealed []aRevealingOwner, removed ...string) aDevicesAnswer {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"invite_token": token, "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": threshold, "removed": removed, "added": added, "revealed": revealed})
	w := theDeviceAnswers(r, b)
	a := aDevicesAnswer{code: w.Code, body: w.Body.String(), refusal: w.Header().Get("Refusal-Code")}
	var out struct {
		Sig string `json:"signature_b64"`
		anOwnersSignaturePlace
	}
	if json.Unmarshal(w.Body.Bytes(), &out) == nil {
		a.sig, _ = base64.StdEncoding.DecodeString(out.Sig)
		a.at = out.anOwnersSignaturePlace
	}
	return a
}

// theDeviceAnswers asks the owner's device to sign as body says, and asks
// again, for up to 30 seconds, while the device answers that every one of
// the organisation's witnesses answered and they do not hold its log yet
// (one that could not be asked is answered at once). The machine sends each
// event to its witnesses as it is added, so a device asked straight after can
// be early; it signs nothing then and asks the person to try again shortly,
// which is what this does.
func theDeviceAnswers(r http.Handler, body []byte) *httptest.ResponseRecorder {
	deadline := time.Now().Add(30 * time.Second)
	for {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", bytes.NewReader(body)))
		said := w.Body.String()
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(said, "could confirm its key history yet") ||
			!strings.Contains(said, " 0 could not be asked") || time.Now().After(deadline) {
			return w
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// aChange is a rotation of the organisation, as somebody might prepare it.
type aChange struct {
	keys   []string
	kt, nt string
	next   []string
	owners []string
	// cut drops the organisation's witnesses.
	cut bool
	// anchors are seals anchored after the owners'.
	anchors []json.RawMessage
}

// aRotation builds c as the next event of the organisation's log.
func (o *anOrganisation) aRotation(t *testing.T, c aChange) []byte {
	t.Helper()
	events, err := o.m.DataStore.GetEvents(o.a.MachineAID)
	if err != nil || len(events) == 0 {
		t.Fatal(err)
	}
	tipRaw, _ := base64.StdEncoding.DecodeString(events[len(events)-1].RawBytesB64)
	tip, err := keri.ParseEvent(tipRaw)
	if err != nil {
		t.Fatal(err)
	}
	firstRaw, _ := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	first, _ := keri.ParseEvent(firstRaw)
	var seals []json.RawMessage
	for _, owner := range c.owners {
		seal, err := drivers.OwnerSeal(owner)
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, seal)
	}
	seals = append(seals, c.anchors...)
	toad := 1
	in := keri.RotationInput{Prefix: o.a.MachineAID, Keys: c.keys, PriorSAID: tip.SAID, SN: int(tip.SN) + 1,
		NextDigests: c.next, Isith: json.RawMessage(c.kt), Nsith: json.RawMessage(c.nt),
		PriorWitnesses: first.Witnesses, Toad: &toad, Data: seals}
	if c.cut {
		zero := 0
		in.Cuts, in.Toad = first.Witnesses, &zero
	}
	raw, err := keri.BuildRotation(in)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// theMachinesKey is the machine's key the organisation's log lists now.
func (o *anOrganisation) theMachinesKey(t *testing.T) string {
	t.Helper()
	id, err := o.m.DataStore.GetIdentity()
	if err != nil || id == nil {
		t.Fatal(err)
	}
	return id.PublicKey
}

func (a aDevicesAnswer) signedWith(key string, raw []byte) bool {
	pub, err := login.DecodeVerkey(key)
	return err == nil && a.code == http.StatusOK && len(a.sig) > 0 && ed25519.Verify(pub, raw, a.sig)
}

// seventeenOwners is a change that names one owner more than a device
// checks the sets of.
func seventeenOwners(t *testing.T, machine string) aChange {
	t.Helper()
	x := aChange{keys: []string{machine}, kt: `"1"`, nt: `"1"`}
	n := mostOwnersARotationIsCheckedFor + 1
	seeds := signerSeeds(3*n, 60)
	for i := 0; i < n; i++ {
		x.owners = append(x.owners, fmt.Sprintf("EOwner%02d%s", i, strings.Repeat("0", 36)))
		x.keys = append(x.keys, seeds[i].key())
		for _, k := range seeds[n+2*i : n+2*i+2] {
			d, err := keri.NextDigest(k.key())
			if err != nil {
				t.Fatal(err)
			}
			x.next = append(x.next, d)
		}
	}
	return x
}

const nested1Of2 = `[{"1":["1","1"]},{"1":["1","1"]}]`

// bringingIn is the honest change that brings aid in beside the founding
// owner, 1 of 2, while the log names the founding owner alone.
func (o *anOrganisation) bringingIn(t *testing.T, aid string) aChange {
	t.Helper()
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	return aChange{keys: []string{o.theMachinesKey(t), founder1, o.people[aid][0].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 2), o.pairOf(t, aid, 1)...), nt: nested1Of2,
		owners: []string{o.a.OwnerAID, aid}}
}

func TestRule06AnOwnersDeviceSignsOnlyARotationThatKeepsTheRules(t *testing.T) {
	o := aFoundedOrganisation(t)
	cAID := o.aProvenPerson(t, 85, 20)
	machine := o.theMachinesKey(t)
	c := o.people[cAID]
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	machineDigest, _ := keri.NextDigest(machine)

	// The organisation names its founding owner alone. Bringing C in, 1 of 2,
	// as the person agreed, with the keys C's identity signed for.
	r := o.theFoundersDevice(t, "tok")
	bringIn := o.bringingIn(t, cAID)
	cs := []anIncomingOwner{o.bindingOf(t, cAID)}

	for name, tc := range map[string]struct {
		change    func(c aChange) aChange
		threshold int
		want      string
	}{
		"the machine's key committed to as a next key": {func(x aChange) aChange {
			x.next = append(append([]string{}, x.next[:2]...), machineDigest, x.next[3])
			return x
		}, 1, "machine's key as a next key"},
		"a next key that is nobody's pair": {func(x aChange) aChange {
			x.next = append(append([]string{}, x.next...), machineDigest)
			return x
		}, 1, "does not pair every owner"},
		"a next threshold any one key meets, not one per owner": {func(x aChange) aChange {
			x.nt = `["1","1","1","1"]`
			return x
		}, 1, "next threshold"},
		"a next threshold for 1 of 2 when 2 of 2 was agreed": {func(x aChange) aChange { return x }, 2, "next threshold"},
		"a threshold more owners than are named":             {func(x aChange) aChange { return x }, 3, "owners that rotation names"},
		"the owners' keys given signing weight": {func(x aChange) aChange {
			x.kt = `"1"`
			return x
		}, 1, "signing threshold"},
		"the witnesses cut": {func(x aChange) aChange {
			x.cut = true
			return x
		}, 1, "witnesses"},
		"the founder named with a key their log never committed to": {func(x aChange) aChange {
			x.keys = []string{machine, c[3].key(), c[0].key()}
			return x
		}, 1, "not the key their next keys commit to"},
		"no owner named": {func(x aChange) aChange {
			x.owners = nil
			return x
		}, 1, "names no owner"},
		"more owners than the device checks": {func(x aChange) aChange { return seventeenOwners(t, machine) }, 1, "more than this device checks"},
		"something anchored besides the owners": {func(x aChange) aChange {
			x.anchors = []json.RawMessage{json.RawMessage(`{"i":"` + cAID + `","s":"1","d":"` + cAID + `"}`)}
			return x
		}, 1, "anchors something that is not an owner"},
		"an owner's seal anchored twice": {func(x aChange) aChange {
			x.owners = []string{o.a.OwnerAID, cAID, o.a.OwnerAID}
			return x
		}, 1, "does not anchor exactly the seals"},
		"the founder's key revealed and committed to again": {func(x aChange) aChange {
			x.next = append(o.founderPair(t, 1), x.next[2:]...)
			return x
		}, 1, "reveals " + o.a.OwnerAID + "'s key and commits to it again"},
		"the founder left out, as agreed, so this device is not named": {func(x aChange) aChange {
			return aChange{keys: []string{machine, c[0].key()}, kt: `["1","0"]`, next: o.pairOf(t, cAID, 1),
				nt: `[["1","1"]]`, owners: []string{cAID}}
		}, 1, "does not name " + o.a.OwnerAID},
		"the founder committed to a pair this device did not derive": {func(x aChange) aChange {
			x.next = append(o.founderPair(t, 3), x.next[2:]...)
			return x
		}, 1, "does not commit to the next key this device derived"},
		"the founder's post-quantum commitment left out": {func(x aChange) aChange {
			x.next = append([]string{o.founderPair(t, 2)[0], o.founderPair(t, 3)[1]}, x.next[2:]...)
			return x
		}, 1, "leaves out this device's post-quantum commitment"},
	} {
		removed := []string(nil)
		if strings.Contains(name, "left out, as agreed") {
			removed = []string{o.a.OwnerAID}
		}
		raw := o.aRotation(t, tc.change(bringIn))
		if a := askTheDeviceToAdd(t, r, "tok", raw, tc.threshold, cs, removed...); a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}
	// A rotation carrying a field KERI does not give one: it is not signed.
	withAField := strings.Replace(string(o.aRotation(t, bringIn)), `,"a":`, `,"x":"1","a":`, 1)
	if a := askTheDeviceToAdd(t, r, "tok", []byte(withAField), 1, cs); a.code != http.StatusConflict || !strings.Contains(a.body, "a rotation does not have") {
		t.Errorf("a rotation with a field a rotation does not have was answered %d %q", a.code, a.body)
	}
	// What a rotation cannot show through the route: the device's own log, the
	// bytes it was handed, and the owner identity it signs as. Asked of the
	// device's check directly, with its root seed and the log it verified.
	root, err := secureenclave.LoadRootSeed(o.owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	events, kel, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
	if err != nil {
		t.Fatal(err)
	}
	honest := o.aRotation(t, bringIn)
	ev, _ := keri.ParseEvent(honest)
	proved := map[string]drivers.NamedOwner{cAID: {AID: cAID, Key: c[0].key(), Next: o.pairOf(t, cAID, 1)}}
	unowned := append([]map[string]interface{}{}, kel...)
	unowned[0] = map[string]interface{}{}
	for k, v := range kel[0] {
		unowned[0][k] = v
	}
	unowned[0]["a"] = []interface{}{}
	for name, tc := range map[string]struct {
		me     string
		kel    []map[string]interface{}
		raw    []byte
		agreed ceremonyAgreed
		want   string
	}{
		"a log that pairs no owner with a key": {o.a.OwnerAID, unowned, honest,
			ceremonyAgreed{Threshold: 1, Added: proved}, "does not pair each of its owners"},
		"bytes that are not a rotation": {o.a.OwnerAID, kel, []byte("not an event"),
			ceremonyAgreed{Threshold: 1, Added: proved}, "unreadable"},
		"an owner already, agreed to as if brought in": {o.a.OwnerAID, kel, honest,
			ceremonyAgreed{Threshold: 1, Added: map[string]drivers.NamedOwner{cAID: proved[cAID], o.a.OwnerAID: {}}}, "is an owner already"},
		"C's place, asked of a device that does not hold C's key": {cAID, kel, honest,
			ceremonyAgreed{Threshold: 1, Added: proved}, "does not reveal this device's owner key"},
	} {
		if _, why := whatRule6RefusesOf(root, tc.me, events, tc.kel, newest, tc.raw, ev, tc.agreed); !strings.Contains(why, tc.want) {
			t.Errorf("%s: refused for %q, want a refusal saying %q", name, why, tc.want)
		}
	}
	// The second check of the next threshold refuses one fewer owners than
	// agreed could meet, and one nobody can meet.
	for nt, want := range map[string]string{
		`["1","1","1","1"]`:               "can be met by 1 owners, fewer than the 2 agreed",
		`[["1","1"],["1","1"],["1","1"]]`: "cannot be met even by every owner together",
	} {
		if why := fewerThanTheThresholdMeet(json.RawMessage(nt), 2, 2); !strings.Contains(why, want) {
			t.Errorf("next threshold %s over 2 owners at 2: %q, want %q", nt, why, want)
		}
	}

	// Nothing refused was remembered as signed: the honest change is signed.
	raw := o.aRotation(t, bringIn)
	a := askTheDeviceToAdd(t, r, "tok", raw, 1, cs)
	if !a.signedWith(founder1, raw) {
		t.Fatalf("the change the person agreed to was not signed: %d %s", a.code, a.body)
	}
	if a.at != (anOwnersSignaturePlace{Generation: 1, Index: 1, Ondex: 0}) {
		t.Fatalf("the signature's place is %+v, want generation 1 at key 1 opening digest 0", a.at)
	}
	// A different event at the same place is never signed after it.
	other := o.aRotation(t, aChange{keys: bringIn.keys, kt: bringIn.kt, next: bringIn.next,
		nt: `[["1","1"],["1","1"]]`, owners: bringIn.owners})
	if a := askTheDeviceToAdd(t, r, "tok", other, 2, cs); a.code != http.StatusConflict {
		t.Fatalf("a second event at a place already signed was answered %d %s", a.code, a.body)
	}
}

// Once C is an owner and the founding owner changes the keys without them,
// C is carried forward exactly as the log lists them, and nobody else may
// change C's place. The device of an owner carried forward does not sign.
func TestRule06NobodyButAnOwnerChangesTheirPlace(t *testing.T) {
	o, carried := anOrganisationWithCBroughtIn(t)
	machine := o.theMachinesKey(t)
	c := o.people[deviceC]
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	// One case below is a hand-over, which rule 6 refuses first until a
	// handed-over organisation can rotate again; it checks the refusal that
	// still holds once one can. Every other case lists the machine's key.
	aHandOverMayStart(t)

	for name, tc := range map[string]struct {
		change    func(x aChange) aChange
		threshold int
		removed   []string
		want      string
	}{
		"C, not signing, listed with another pair": {func(x aChange) aChange {
			x.next = append(o.founderPair(t, 3), o.pairOf(t, deviceC, 2)...)
			return x
		}, 1, nil, "other than the log's"},
		"C, not signing, listed with another key": {func(x aChange) aChange {
			x.keys = []string{machine, founder2, c[2].key()}
			return x
		}, 1, nil, "other than the log's"},
		"C left out, which was not agreed": {func(x aChange) aChange {
			return aChange{keys: []string{machine, founder2}, kt: `["1","0"]`, next: o.founderPair(t, 3),
				nt: `[["1","1"]]`, owners: []string{o.a.OwnerAID}}
		}, 1, nil, "leaves out"},
		"C still named although the change removes them": {func(x aChange) aChange { return x }, 1, []string{deviceC}, "whom the change was to remove"},
		"handed to both owners at 2 of 2 while C, carried, cannot sign": {func(x aChange) aChange {
			return aChange{keys: []string{founder2, c[0].key()}, kt: `["1","0"]`, next: x.next,
				nt: `[["1","1"],["1","1"]]`, owners: x.owners}
		}, 2, nil, "not a key state the owners may make"},
		"C revealing and taking the founder's next pair, the founder C's": {func(x aChange) aChange {
			x.keys = []string{machine, founder2, c[1].key()}
			x.next = append(o.pairOf(t, deviceC, 2), o.founderPair(t, 3)...)
			return x
		}, 1, nil, "somewhere other than its own place"},
		"the founding owner carried, so their device takes no part": {func(x aChange) aChange {
			x.keys = []string{machine, founder1, c[1].key()}
			x.next = append(o.founderPair(t, 2), o.pairOf(t, deviceC, 2)...)
			return x
		}, 1, nil, "carries this owner forward"},
	} {
		r := o.theFoundersDevice(t, "tok-"+name)
		raw := o.aRotation(t, tc.change(carried))
		if a := askTheDevice(t, r, "tok-"+name, raw, tc.threshold, tc.removed...); a.code != http.StatusConflict || !strings.Contains(a.body, tc.want) {
			t.Errorf("%s: answered %d %q, want a refusal saying %q", name, a.code, a.body, tc.want)
		}
	}

	// Each change it signs is asked of a device of its own: a device signs one
	// rotation at each place of the organisation's log, and these all go at
	// the same place.
	for name, tc := range map[string]struct {
		change    func(o *anOrganisation, carried aChange) aChange
		threshold int
		removed   []string
	}{
		"C carried forward unchanged": {func(_ *anOrganisation, carried aChange) aChange { return carried }, 1, nil},
		"C revealing their own next key too": {func(o *anOrganisation, carried aChange) aChange {
			carried.keys[2] = o.people[deviceC][1].key()
			carried.next = append(o.founderPair(t, 3), o.pairOf(t, deviceC, 2)...)
			return carried
		}, 1, nil},
		"C removed, as agreed": {func(o *anOrganisation, carried aChange) aChange {
			return aChange{keys: carried.keys[:2], kt: `["1","0"]`, next: o.founderPair(t, 3),
				nt: `[["1","1"]]`, owners: []string{o.a.OwnerAID}}
		}, 1, []string{deviceC}},
		"the threshold raised to 2 of 2, as agreed": {func(_ *anOrganisation, carried aChange) aChange {
			carried.nt = `[["1","1"],["1","1"]]`
			return carried
		}, 2, nil},
	} {
		o, carried := o, carried
		if name != "C carried forward unchanged" {
			o, carried = anOrganisationWithCBroughtIn(t)
		}
		_, founder2, _, _ := o.theFoundersKeys(t, 2)
		r := o.theFoundersDevice(t, "ok-"+name)
		raw := o.aRotation(t, tc.change(o, carried))
		// C, revealing their key, bound the pair listed for them with it.
		var revealed []aRevealingOwner
		if strings.HasPrefix(name, "C revealing") {
			revealed = []aRevealingOwner{aRevealingOwnersStatement(t, deviceC, o.people[deviceC][1], o.pairOf(t, deviceC, 2), o.thePlaceOfTheNextChange(t))}
		}
		a := askTheDeviceAsTheTermsSay(t, r, "ok-"+name, raw, tc.threshold, nil, revealed, tc.removed...)
		if !a.signedWith(founder2, raw) {
			t.Errorf("%s: not signed: %d %s", name, a.code, a.body)
		}
		if a.at.Generation != 2 || a.at.Index != 1 || a.at.Ondex != 0 || a.at.CurrentOnly {
			t.Errorf("%s: signed at %+v, want generation 2 at key 1 opening digest 0", name, a.at)
		}
	}
}

// anOrganisationWithCBroughtIn is an organisation whose founding owner
// brought C in at 1 of 2, and the change that carries C forward unchanged.
func anOrganisationWithCBroughtIn(t *testing.T) (*anOrganisation, aChange) {
	t.Helper()
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	return o, aChange{keys: []string{o.theMachinesKey(t), founder2, o.people[deviceC][0].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 3), o.pairOf(t, deviceC, 1)...), nt: nested1Of2,
		owners: []string{o.a.OwnerAID, deviceC}}
}

// servedOnItsSite serves the organisation as its phones reach it: the signer
// and ceremony routes, and its log at the address its invitations name.
func (o *anOrganisation) servedOnItsSite(t *testing.T) *httptest.Server {
	t.Helper()
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1") // the organisation is on this machine in the test
	aid := o.a.MachineAID
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) {
		o.m.mountSignerRoutes(r)
		o.m.mountOwnerCeremonyRoutes(r)
	})
	r.Get("/public/oobi/{aid}", func(w http.ResponseWriter, req *http.Request) {
		if chi.URLParam(req, "aid") != aid {
			http.NotFound(w, req)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kel": o.m.kelToPresent(aid)})
	})
	org := httptest.NewServer(r)
	t.Cleanup(org.Close)
	return org
}

// aPhoneRedeems has phone accept the invite token of the organisation served
// at base through the real sign_org ask, as the person scanning it does, and
// answers what the ask returned.
func aPhoneRedeems(t *testing.T, phone *CoreServer, base, aid, token string) map[string]interface{} {
	t.Helper()
	phone.verifyParty = func(aid, _, _ string) (login.VerifiedParty, error) { return login.PartyForATest(aid), nil }
	ceremony, _ := ceremonyOfAToken.Load(token)
	id, _ := ceremony.(string)
	p := signerPayload{OrgName: "Test Organisation", OrgAID: aid, SiteAID: aid,
		SiteOOBI: base + "/public/oobi/" + aid, InviteToken: token, CeremonyID: id}.asItsOrganisationSignsAt(base)
	// Signed by whoever signed the invite the machine really minted.
	p.SignerOOBI = base + "/public/oobi/" + whoSignedTheInvite(t, token)
	ask, _ := json.Marshal(p)
	out, err := addSignerAsk{}.Execute(phone, AskContext{Base: base, Token: token, AskBytes: ask, T: 4}, ScanDecision{Approved: true})
	if err != nil {
		t.Fatalf("the phone could not accept %s: %v", token, err)
	}
	// What the person is shown to read to the other owners.
	if aid, _ := out["owner_aid"].(string); aid != "" {
		codesThePhonesShowed.Store(aid, out["comparison_code"])
	}
	return out
}

// whoSignedTheInvite is the identifier that signed the minted Ask whose invite
// code is token.
func whoSignedTheInvite(t *testing.T, token string) string {
	t.Helper()
	mintedAsks.Lock()
	defer mintedAsks.Unlock()
	for _, ask := range mintedAsks.m {
		if jsonStringField(ask, "invite_token") == token {
			return identifierOfOOBI(jsonStringField(ask, "signer_oobi"))
		}
	}
	t.Fatalf("no invite was minted with the code %s", token)
	return ""
}

// codesThePhonesShowed is, by owner identity, the comparison code each
// phone that accepted through aPhoneRedeems showed its person: what that
// person reads to the other owners, over a channel the organisation does not
// carry.
var codesThePhonesShowed sync.Map

// whatThePersonConfirms is added with the comparison code of each owner whose
// code, as phone's own Identity Agent works it out from the terms, is the one
// that owner's phone showed: what a person confirms when the two match. An
// owner whose codes differ is left unconfirmed.
func whatThePersonConfirms(t *testing.T, phone *CoreServer, token string, added []anIncomingOwner) []anIncomingOwner {
	t.Helper()
	r := chi.NewRouter()
	phone.mountCeremonySigningRoutes(r)
	b, _ := json.Marshal(map[string]any{"invite_token": token, "added": added})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-incoming-owners", strings.NewReader(string(b))))
	if w.Code != http.StatusOK {
		t.Fatalf("the phone's Identity Agent did not check the owners brought in: %d %s", w.Code, w.Body)
	}
	var out struct {
		Owners []struct {
			AID, Name, Code, Refused string
		} `json:"owners"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	confirmed := append([]anIncomingOwner(nil), added...)
	for i, a := range confirmed {
		for _, o := range out.Owners {
			if shown, ok := codesThePhonesShowed.Load(a.AID); ok && o.AID == a.AID && o.Refused == "" && o.Code == shown {
				confirmed[i].ComparedCode = o.Code
			}
		}
	}
	return confirmed
}

// aPhoneSigns does what a phone's front end does with the rotation waiting:
// reads it from the organisation, asks its own Identity Agent to sign it with
// what the person agreed to, places the signature where that Identity Agent
// says, and hands it to the organisation.
func aPhoneSigns(t *testing.T, phone *CoreServer, base, token string, threshold int) (int, string) {
	t.Helper()
	code, out, _ := aPhoneSignsAt(t, phone, base, token, threshold)
	return code, out
}

// aPhoneReading is what a phone's front end reads before it asks its own
// Identity Agent to sign: the rotation waiting and its digest, the owners
// brought in as the person confirms them, the statements of the owners named
// now who take part, and who the change removes.
type aPhoneReading struct {
	raw      []byte
	d        string
	added    []anIncomingOwner
	revealed []aRevealingOwner
	removed  []string
}

// whatAPhoneReads reads the rotation waiting for token from the
// organisation at base, and its terms, as phone's front end does.
func whatAPhoneReads(t *testing.T, phone *CoreServer, base, token string) aPhoneReading {
	t.Helper()
	resp, err := http.Get(base + "/api/signer/invites/" + token + "/ceremony-event")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("no rotation is waiting for %s: %v", token, err)
	}
	var offered struct {
		Raw string `json:"raw_b64"`
		D   string `json:"d"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&offered)
	resp.Body.Close()
	raw, _ := base64.StdEncoding.DecodeString(offered.Raw)
	// The owners the person is shown being brought in, each with the proof
	// their own identity gave, are what the person agrees to add; the owners
	// named now who take part come with the statement each signed with the
	// key they reveal; those shown leaving are what they agree to remove.
	resp, err = http.Get(base + "/api/signer/invites/" + token + "/ceremony-terms")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("no terms for %s: %v", token, err)
	}
	var terms struct {
		Owners []struct {
			AID               string           `json:"aid"`
			Existing          bool             `json:"existing"`
			Binding           *anOwnersBinding `json:"binding"`
			RotationSignature string           `json:"rotation_signature"`
		} `json:"owners"`
		Removed []string `json:"removed"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&terms)
	resp.Body.Close()
	read := aPhoneReading{raw: raw, d: offered.D, removed: terms.Removed}
	for _, o := range terms.Owners {
		switch {
		case o.Binding == nil:
		case o.Existing:
			read.revealed = append(read.revealed, aRevealingOwner{AID: o.AID, anOwnersBinding: *o.Binding})
		default:
			read.added = append(read.added, anIncomingOwner{AID: o.AID, anOwnersBinding: *o.Binding, RotationSignature: o.RotationSignature})
		}
	}
	read.added = whatThePersonConfirms(t, phone, token, read.added)
	return read
}

// aPhoneSignsAt is aPhoneSigns, answering too the place the phone's Identity
// Agent said its signature goes.
func aPhoneSignsAt(t *testing.T, phone *CoreServer, base, token string, threshold int) (int, string, anOwnersSignaturePlace) {
	t.Helper()
	read := whatAPhoneReads(t, phone, base, token)
	r := chi.NewRouter()
	phone.mountCeremonySigningRoutes(r)
	a := askTheDeviceAsTheTermsSay(t, r, token, read.raw, threshold, theyHaveSigned(t, read.raw, read.added), read.revealed, read.removed...)
	if a.code != http.StatusOK {
		t.Fatalf("the phone's Identity Agent would not sign for %s: %d %s", token, a.code, a.body)
	}
	sig, err := keri.EncodeIndexedSignature(a.sig, keri.SignaturePlace{Index: a.at.Index, Ondex: a.at.Ondex, CurrentOnly: a.at.CurrentOnly})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"d": read.d, "sigs": []string{sig}})
	resp, err := http.Post(base+"/api/signer/invites/"+token+"/ceremony-signature", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	b, _ := json.Marshal(out)
	return resp.StatusCode, string(b), a.at
}

// Two real phones, the founding owner's and a person brought in, each accept
// through the real sign_org ask as the owner identity the organisation's log
// names (or will name), sign through their own Identity Agent, and the
// organisation applies the rotation: the founding owner reveals the key their
// log committed to, the person brought in signs as a key in force, and the
// machine signs last.
func TestTwoPhonesBringAnOwnerInThroughTheRealRoutes(t *testing.T) {
	o := aFoundedOrganisation(t)
	org := o.servedOnItsSite(t)
	aid := o.a.MachineAID

	code, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, patTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
	pat := adoptingOwner(t)

	// The founding owner's phone agrees as the owner identity the log names,
	// and mints nothing; Pat's mints the owner identity it will be named by.
	before, _ := o.owner.DataStore.MachineOwnerIdentities()
	if got := aPhoneRedeems(t, o.owner, org.URL, aid, founderTok); got["owner_aid"] != o.a.OwnerAID {
		t.Fatalf("the founding owner's phone agreed as %v, not the owner identity the log names, %s", got["owner_aid"], o.a.OwnerAID)
	}
	if after, _ := o.owner.DataStore.MachineOwnerIdentities(); len(after) != len(before) {
		t.Fatalf("the founding owner's phone minted another owner identity to agree with")
	}
	patAID, _ := aPhoneRedeems(t, pat, org.URL, aid, patTok)["owner_aid"].(string)
	if _, minted, _ := pat.DataStore.MachineOwnerIdentity(patAID); !minted {
		t.Fatalf("Pat's phone agreed as %q, which it did not mint", patAID)
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))

	if code, out := aPhoneSigns(t, pat, org.URL, patTok, 1); code != http.StatusAccepted {
		t.Fatalf("Pat's signature: %d %s", code, out)
	}
	if code, out := aPhoneSigns(t, o.owner, org.URL, founderTok, 1); code != http.StatusCreated {
		t.Fatalf("the founding owner's signature, the last an owner gives, did not make the rotation: %d %s", code, out)
	}
	_, owners := o.newest(t)
	if len(owners) != 2 || owners[0].AID != o.a.OwnerAID || owners[1].AID != patAID {
		t.Fatalf("the log names %+v, want the founding owner and Pat", owners)
	}
	_, founder1, _, _ := o.theFoundersKeys(t, 1)
	if owners[0].Key != founder1 {
		t.Fatalf("the founding owner is listed with %s, not the key their log committed to", owners[0].Key)
	}
}

// An owner's device signs a routine rotation that names a new key for the
// organisation's machine only with the machine's attestation of that key, as
// the terms give it, and only where the attestation vouches for the key the
// rotation lists first: not without it, and not with one over other keys.
func TestAnOwnersDeviceSignsANewMachineKeyOnlyWithItsAttestation(t *testing.T) {
	o := aFoundedOrganisation(t)
	org := o.servedOnItsSite(t)
	aid := o.a.MachineAID

	code, c, body := o.start(t, `{"new_machine_key":true}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	token := tokenOf(t, c, o.a.OwnerAID)
	aPhoneRedeems(t, o.owner, org.URL, aid, token)
	o.m.completeCeremonyIfReady(o.ceremony(t))

	get := func(path string, into any) {
		t.Helper()
		resp, err := http.Get(org.URL + "/api/signer/invites/" + token + path)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %v", path, err)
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
		MachineKey      string                `json:"machine_key"`
		MachineOffer    *pairingBeginResponse `json:"machine_offer"`
		MachineProposal string                `json:"machine_proposal"`
	}
	get("/ceremony-terms", &terms)
	if terms.MachineOffer == nil || terms.MachineOffer.PublicKey != terms.MachineKey || terms.MachineOffer.Attestation == "" {
		t.Fatalf("the terms do not carry the machine's attestation of its new key: %+v", terms)
	}
	if terms.MachineProposal == "" {
		t.Fatal("the terms do not carry the machine in force's proposal of its new key")
	}

	device := chi.NewRouter()
	o.owner.mountCeremonySigningRoutes(device)
	askWith := func(offer *pairingBeginResponse, proposal string) *httptest.ResponseRecorder {
		b, _ := json.Marshal(map[string]any{"invite_token": token, "raw_b64": offered.Raw, "threshold": 1,
			"machine_offer": offer, "machine_proposal": proposal})
		rec := httptest.NewRecorder()
		device.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/redeemed-invites/ceremony-signature", strings.NewReader(string(b))))
		return rec
	}
	ask := func(offer *pairingBeginResponse) *httptest.ResponseRecorder {
		return askWith(offer, terms.MachineProposal)
	}
	// The new key attested, and proposed by nobody, or by a key other than
	// the machine's in force, or for another ceremony: not signed.
	notProposed := func(what, proposal string) {
		t.Helper()
		rec := askWith(terms.MachineOffer, proposal)
		if rec.Code != http.StatusConflict || rec.Header().Get("Refusal-Code") != codeMachineKeyNotProposed {
			t.Errorf("%s was answered %d %s", what, rec.Code, rec.Body)
		}
	}
	notProposed("a new machine key nobody proposed", "")
	text, _ := machineProposalText(aid, o.ceremony(t).From, "another ceremony", terms.MachineKey)
	_, other, _ := ed25519.GenerateKey(nil)
	notProposed("a proposal signed by another key", base64.StdEncoding.EncodeToString(ed25519.Sign(other, text)))
	seed, err := o.m.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	notProposed("the machine's proposal for another ceremony", base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), text)))
	clear(seed)
	if rec := ask(nil); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "machine_offer") {
		t.Errorf("a new machine key with no attestation was answered %d %s", rec.Code, rec.Body)
	}
	otherKeys := *terms.MachineOffer
	otherKeys.BackupSigningKey = base64.StdEncoding.EncodeToString(make([]byte, 32))
	if rec := ask(&otherKeys); rec.Code != http.StatusConflict {
		t.Errorf("an attestation over other keys was answered %d %s", rec.Code, rec.Body)
	}
	rec := ask(terms.MachineOffer)
	if rec.Code != http.StatusOK {
		t.Fatalf("the device would not sign the attested new key: %d %s", rec.Code, rec.Body)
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
	b, _ := json.Marshal(map[string]any{"d": offered.D, "sigs": []string{sig}})
	resp, err := http.Post(org.URL+"/api/signer/invites/"+token+"/ceremony-signature", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("the owner's signature did not make the routine rotation: %d", resp.StatusCode)
	}
	if id, _ := o.m.DataStore.GetIdentity(); id.PublicKey != terms.MachineKey {
		t.Fatalf("the machine signs with %s, not the attested key %s", id.PublicKey, terms.MachineKey)
	}
}
