package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authorisation"
	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/ownership"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// anHonestFounding founds a machine through the real routes, an owner's device
// claiming it, and gives back both and what the founding was.
func anHonestFounding(t *testing.T) (*foundingMachine, *CoreServer, store.FoundingAttempt, map[string]json.RawMessage) {
	t.Helper()
	aMachineThatMayFound(t)
	owner := adoptingOwner(t)
	m, a := foundedBy(t, owner)
	events, err := m.DataStore.GetEvents(a.MachineAID)
	if err != nil || len(events) != 1 {
		t.Fatalf("the founded log: %v %v", events, err)
	}
	raw, _ := base64.StdEncoding.DecodeString(events[0].RawBytesB64)
	var founding map[string]json.RawMessage
	if err := json.Unmarshal(raw, &founding); err != nil {
		t.Fatal(err)
	}
	return m, owner, a, founding
}

// theOwnerKeysOf is the owner key the owner's root makes for identity at
// generation 0, and the digests of its next pair.
func theOwnerKeysOf(t *testing.T, owner *CoreServer, identity string) (key string, next []string) {
	t.Helper()
	root, err := storedRootSeed(owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	k, err := ownerKeyAt(root, identity, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := ownerCommitmentAt(root, identity, 1)
	if err != nil {
		t.Fatal(err)
	}
	return iacrypto.VerkeyQB64(k.Public().(ed25519.PublicKey)), []string{c.Classical, c.PostQuantum}
}

func stringsIn(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%s is not a list of strings: %v", raw, err)
	}
	return out
}

// The rules an organisation's keys obey (ADR-087 Amendment 6). One test per
// rule, named for it, so the list of rules and the list of proofs cannot drift
// apart. A rule whose proof lives in another file or package names that test
// here. Rules 4 and 5 are in an_organisations_owners_change_its_owners_test.go.

func TestRule01AFoundingListsTheMachinesKeyAndTheFoundingOwnersKey(t *testing.T) {
	m, owner, a, founding := anHonestFounding(t)
	machineKey, err := m.DataStore.GetIdentity()
	if err != nil || machineKey == nil {
		t.Fatal(err)
	}
	ownerKey, next := theOwnerKeysOf(t, owner, a.OwnerAID)
	if got := stringsIn(t, founding["k"]); !slices.Equal(got, []string{machineKey.PublicKey, ownerKey}) {
		t.Errorf("the founding lists %v, want the machine's key then the owner's: %s, %s", got, machineKey.PublicKey, ownerKey)
	}
	if got := string(founding["kt"]); got != `["1","0"]` {
		t.Errorf("the signing threshold is %s, want the machine's key alone to sign: [\"1\",\"0\"]", got)
	}
	if got := stringsIn(t, founding["n"]); !slices.Equal(got, next) {
		t.Errorf("the founding commits to %v, want the owner's next pair %v and nothing of the machine's", got, next)
	}
	if got := string(founding["nt"]); got != `["1","1"]` {
		t.Errorf("the next threshold is %s, want either of the owner's next keys: [\"1\",\"1\"]", got)
	}
	if got := stringsIn(t, founding["c"]); len(got) != 0 {
		t.Errorf("the founding sets the traits %v", got)
	}
	if _, delegated := founding["di"]; delegated || string(founding["t"]) != `"icp"` {
		t.Errorf("the founding is a %s naming a delegator: %v", founding["t"], delegated)
	}
}

func TestRule02TheOwnersKeyIsMadeForTheOwnerIdentityTheFoundingNames(t *testing.T) {
	// With a founding owner named apart from the claimer, the key is the
	// founding owner's, never the claimer's.
	_, owner, c := aClaimToRefuse(t, true)
	if c.attempt.OwnerAID == c.attempt.ClaimerAID {
		t.Fatal("the claim names no owner apart from its claimer")
	}
	forOwner, next := theOwnerKeysOf(t, owner, c.attempt.OwnerAID)
	forClaimer, _ := theOwnerKeysOf(t, owner, c.attempt.ClaimerAID)
	if c.req.OwnerKey != forOwner || c.req.OwnerKey == forClaimer {
		t.Fatalf("the request carries %s; the owner's key is %s and the claimer's %s", c.req.OwnerKey, forOwner, forClaimer)
	}
	if !slices.Equal([]string{c.req.OwnerNextDigest, c.req.OwnerNextPostQuantumDigest}, next) {
		t.Fatal("the request does not carry the owner's next pair")
	}

	// A machine refuses a prepare without them, or with them wrong, and
	// prepares nothing. Each request is signed again by the claimer and the
	// founding owner after the change, as an honest device would sign it, so
	// it is refused for that one thing.
	for name, change := range map[string]func(*aClaim){
		"no owner key":         func(c *aClaim) { c.req.OwnerKey = "" },
		"no next digest":       func(c *aClaim) { c.req.OwnerNextDigest = "" },
		"no post-quantum next": func(c *aClaim) { c.req.OwnerNextPostQuantumDigest = "" },
		"the machine's key":    func(c *aClaim) { c.req.OwnerKey = c.offer.PublicKey },
		"one digest twice":     func(c *aClaim) { c.req.OwnerNextPostQuantumDigest = c.req.OwnerNextDigest },
		"another owner key":    func(c *aClaim) { c.req.OwnerKey = forClaimer },
	} {
		t.Run(name, func(t *testing.T) {
			m, owner, c := aClaimToRefuse(t, true)
			change(&c)
			refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusForbidden, "does not carry its owner's key")
		})
	}
	t.Run("no signature", func(t *testing.T) {
		m, owner, c := aClaimToRefuse(t, true)
		c = c.resigned(t, owner)
		c.req.OwnerKeySignature = "" // outside the text the others sign
		refusedNothingPrepared(t, m, c, http.StatusForbidden, "does not carry its owner's key")
	})
}

// Every way a founding can differ is a published case of the device's check
// (ownership.TestThePublishedPreparedFoundingVectorsAreWhatTheCodeMakes).
// Here, the check the device runs on a founding a real machine prepared
// passes only with the device's own key and pair.
func TestRule03TheOwnersDeviceChecksTheFoundingBeforeItAnchorsIt(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	status, got, body := c.prepare(t, m)
	if status != http.StatusOK {
		t.Fatalf("prepare: %d %s", status, body)
	}
	rule := owner.foundingWitnessRule(attemptParams{adoptRequest: adoptRequest{AcceptNeverConfirmed: true}})
	expected := ownership.Expected{Key: c.offer.PublicKey, OwnerKey: c.req.OwnerKey, OwnerNextDigest: c.req.OwnerNextDigest,
		OwnerNextPostQuantumDigest: c.req.OwnerNextPostQuantumDigest, Owner: c.attempt.OwnerAID, Witnesses: rule}
	if _, err := ownership.CheckPreparedFounding([]byte(got.Prepared), expected); err != nil {
		t.Fatalf("the device refuses the founding it asked for: %v", err)
	}
	another, _, err := owner.mintAMachineOwnerIdentity("another", machineKindIndividual)
	if err != nil {
		t.Fatal(err)
	}
	other, otherNext := theOwnerKeysOf(t, owner, another)
	for name, tc := range map[string]struct {
		change func(*ownership.Expected)
		want   error
	}{
		"another owner key": {func(e *ownership.Expected) { e.OwnerKey = other }, ownership.ErrWrongKey},
		"another next pair": {func(e *ownership.Expected) {
			e.OwnerNextDigest, e.OwnerNextPostQuantumDigest = otherNext[0], otherNext[1]
		}, ownership.ErrWrongNextKey},
	} {
		e := expected
		tc.change(&e)
		if _, err := ownership.CheckPreparedFounding([]byte(got.Prepared), e); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

// Rule 6 is tested in an_owners_device_signs_only_a_rotation_that_keeps_the_rules_test.go,
// with rules 4 and 5 in an_organisations_owners_change_its_owners_test.go.

func TestRule07TheOwnersAreReadOneWay(t *testing.T) {
	seal := func(aid string) map[string]interface{} { return map[string]interface{}{"i": aid, "s": "0", "d": aid} }
	icp := map[string]interface{}{"t": "icp", "s": "0", "i": "EORG", "k": []interface{}{"DMACHINE", "DFOUNDER0"},
		"n": []interface{}{"EF1", "EF1PQ"}, "a": []interface{}{seal("EFOUNDER")}}
	// An interaction anchors seals of the same shape and names nobody.
	ixn := map[string]interface{}{"t": "ixn", "s": "1", "i": "EORG", "a": []interface{}{seal("ECREDENTIAL")}}
	namesNone := map[string]interface{}{"t": "rot", "s": "2", "i": "EORG", "k": []interface{}{"DMACHINE2"},
		"n": []interface{}{"EM3"}, "a": []interface{}{}}
	namesAnother := map[string]interface{}{"t": "rot", "s": "3", "i": "EORG", "k": []interface{}{"DMACHINE3", "DSECOND0"},
		"n": []interface{}{"ES1", "ES1PQ"}, "a": []interface{}{seal("ESECOND")}}

	kel := []map[string]interface{}{icp, ixn, namesNone, namesAnother}
	sets, err := drivers.OwnerSetsByEvent(kel)
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"EFOUNDER"}, {"EFOUNDER"}, nil, {"ESECOND"}}
	for i := range want {
		if !slices.Equal(sets[i], want[i]) {
			t.Errorf("after event %d the owners are %v, want %v", i, sets[i], want[i])
		}
	}

	// An establishment event that names none has no owners: the machine obeys
	// nobody, and every reader says so.
	upToNone := kel[:3]
	s := serverWithIdentity(t, "EORG")
	s.KeriDriver = &driverfake.Engine{GetKelFunc: func(string) (*drivers.DriverKelResponse, error) {
		return &drivers.DriverKelResponse{AID: "EORG", KEL: upToNone}, nil
	}}
	if oa, err := s.ownerAuthorityFor("EFOUNDER"); !errors.Is(err, errNotAnOwner) {
		t.Errorf("an owner the newest establishment event does not name was obeyed: %+v, %v", oa, err)
	}
	machine, _ := ownersFromKEL(upToNone)
	verifier, _ := authorisation.OwnersFromKEL(upToNone)
	if len(machine) != 0 || len(verifier) != 0 {
		t.Errorf("the readers name owners after an event that names none: machine %v, verifier %v", machine, verifier)
	}
	// The two-log check reads the same set: TestARotationThatNamesNoOwnersLeavesNoOwner
	// in identity-agent-core/ownership.
}

// Each event is judged as any verifier judges it (drivers.ValidateKELFromBytes)
// on the organisation's real log, signed by each party alone and together. A
// hand-over the owners make alone is TestAHandOverIsOneRotationTheOwnersSign;
// owners below their threshold, TestOneOwnerBelowTheThresholdChangesNothing.
func TestRule08WhoAloneCanDoWhat(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	stored, _ := o.m.DataStore.GetEvents(id.AID)
	var raws [][]byte
	var sigs [][]string
	for _, e := range stored {
		raw, _ := base64.StdEncoding.DecodeString(e.RawBytesB64)
		raws, sigs = append(raws, raw), append(sigs, e.ControllerSignatures())
	}
	tip := stored[len(stored)-1]
	accepted := func(raw []byte, by ...string) bool {
		t.Helper()
		res, err := drivers.ValidateKELFromBytes(drivers.ValidateKELInput{AID: id.AID,
			RawEvents: append(slices.Clone(raws), raw), Signatures: append(slices.Clone(sigs), by)})
		return err == nil && res.KelVerified
	}
	sign := func(key ed25519.PrivateKey, raw []byte, at keri.SignaturePlace) string {
		t.Helper()
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), at)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	machineSeed, err := o.m.ownSeedForKey(id.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	machine := ed25519.NewKeyFromSeed(machineSeed)
	founderNow, _, _, _ := o.theFoundersKeys(t, 0)
	founderNext, _, _, _ := o.theFoundersKeys(t, 1)
	somebodyElse := ed25519.NewKeyFromSeed(make([]byte, 32))

	// Daily work: the machine alone, and nobody else.
	committer := o.m.KeriDriver.(eventCommitter)
	tipSAID := eventSAID(t, tip.EventJSON)
	ixn, err := committer.Prepare(keriengine.PrepareRequest{Name: id.AID, Ilk: "ixn",
		Anchors: []json.RawMessage{json.RawMessage(`{"d":"` + tipSAID + `"}`)},
		After:   &keriengine.Place{SN: tip.SequenceNumber, SAID: tipSAID}})
	if err != nil {
		t.Fatal(err)
	}
	if !accepted(ixn.Raw, sign(machine, ixn.Raw, keri.SignaturePlace{Index: 0, CurrentOnly: true})) {
		t.Error("the machine alone could not make an interaction")
	}
	if accepted(ixn.Raw, sign(founderNow, ixn.Raw, keri.SignaturePlace{Index: 1, CurrentOnly: true})) {
		t.Error("an owner's key, which has no signing weight, made an interaction alone")
	}
	if accepted(ixn.Raw, sign(somebodyElse, ixn.Raw, keri.SignaturePlace{Index: 0, CurrentOnly: true})) {
		t.Error("a key the organisation does not list made an interaction")
	}

	// A rotation naming a new machine key: the owners to their threshold and
	// the new key, each needed.
	code, c, out := o.start(t, `{"new_machine_key":true}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, out)
	}
	token := tokenOf(t, c, o.a.OwnerAID)
	o.founderAccepts(t, token)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	rot, ev := o.pending(t, token)
	newSeed, err := o.m.ownSeedForKey(ev.Keys[0])
	if err != nil {
		t.Fatal(err)
	}
	newMachine := ed25519.NewKeyFromSeed(newSeed)
	byNew := sign(newMachine, rot, keri.SignaturePlace{Index: 0, CurrentOnly: true})
	byOld := sign(machine, rot, keri.SignaturePlace{Index: 0, CurrentOnly: true})
	byOwner := sign(founderNext, rot, keri.SignaturePlace{Index: 1, Ondex: 0})
	bySomebodyElse := sign(somebodyElse, rot, keri.SignaturePlace{Index: 0, CurrentOnly: true})
	for name, by := range map[string][]string{
		"the new machine key alone":          {byNew},
		"the machine's key in force alone":   {byOld},
		"the owners alone":                   {byOwner},
		"the owners and the old machine key": {byOld, byOwner},
		"a somebodyElse and the owners":      {bySomebodyElse, byOwner},
	} {
		if accepted(rot, by...) {
			t.Errorf("%s made a rotation that names a new machine key", name)
		}
	}
	if !accepted(rot, byNew, byOwner) {
		t.Error("the owners and the new machine key together could not make the rotation")
	}
}

// eventSAID is the digest an event's JSON carries.
func eventSAID(t *testing.T, js string) string {
	t.Helper()
	var ev struct {
		D string `json:"d"`
	}
	if err := json.Unmarshal([]byte(js), &ev); err != nil {
		t.Fatal(err)
	}
	return ev.D
}

// Daily work through the machine's own route: the engine attaches the
// machine's signature at its place among the organisation's keys, since a
// signature that does not say which of several keys made it is refused. A
// restart (the log loaded again) changes nothing.
func TestRule08TheMachineSignsDailyWorkThroughItsOwnRoute(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	for _, when := range []string{"after the founding", "after a restart"} {
		rec := httptest.NewRecorder()
		o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
			`{"name":"`+id.AID+`","data":[{"d":"`+id.AID+`"}]}`)))
		if rec.Code/100 != 2 {
			t.Fatalf("%s: an interaction was answered %d %s", when, rec.Code, rec.Body)
		}
		if err := o.m.reloadIdentityIntoDriver(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRule09TheMachineNeverRotatesAlone(t *testing.T) {
	t.Run("a recovery rotation", func(t *testing.T) {
		w := aCheckOfABackup(t)
		machine, restored := w.machine, w.fresh
		was, _ := machine.DataStore.GetIdentity()
		before, _ := machine.DataStore.GetEvents(was.AID)
		w.restoredByItsOwner(t)
		now, _ := restored.DataStore.GetIdentity()
		events, _ := restored.DataStore.GetEvents(now.AID)
		last := events[len(events)-1]
		var rot map[string]json.RawMessage
		_ = json.Unmarshal([]byte(last.EventJSON), &rot)
		owners, _ := machine.ownersOfOwnIdentity(was.AID)
		words, _ := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
		// The founding listed generation 0 and committed to 1: the recovery
		// reveals 1 and commits to 2.
		g1, _ := ownerKeyAt(words, owners[0], 1)
		revealed := iacrypto.VerkeyQB64(g1.Public().(ed25519.PublicKey))
		next, _ := ownerCommitmentAt(words, owners[0], 2)
		if k := stringsIn(t, rot["k"]); len(k) != 2 || k[0] != now.PublicKey || k[0] == was.PublicKey || k[1] != revealed {
			t.Errorf("the recovery rotation lists %v, want a new machine key then the owner's revealed key %s", k, revealed)
		}
		if got := string(rot["kt"]); got != `["1","0"]` {
			t.Errorf("the signing threshold is %s, want [\"1\",\"0\"]", got)
		}
		if got := stringsIn(t, rot["n"]); !slices.Equal(got, []string{next.Classical, next.PostQuantum}) {
			t.Errorf("the recovery rotation commits to %v, want the owner's next pair and nothing of the machine's", got)
		}
		if got := string(rot["nt"]); got != `["1","1"]` {
			t.Errorf("the next threshold is %s, want [\"1\",\"1\"]", got)
		}
		if got, _ := drivers.OwnersFromKEL([]map[string]interface{}{jsonFields(t, before[0].EventJSON), jsonFields(t, last.EventJSON)}); !slices.Equal(got, owners) {
			t.Errorf("the recovery rotation names the owners %v, want them named again: %v", got, owners)
		}
		if len(last.Signatures) != 2 {
			t.Errorf("the recovery rotation carries %d signatures, want the new machine key's and the owner's", len(last.Signatures))
		}
	})
	t.Run("a routine rotation", func(t *testing.T) {
		o := aFoundedOrganisation(t)
		was, _ := o.m.DataStore.GetIdentity()
		before, _ := o.m.DataStore.GetEvents(was.AID)

		// The machine asks to rotate by itself, by the route an identity that
		// holds its own key uses: refused, and nothing is added.
		root, _ := storedRootSeed(o.m.DataDir)
		next1, _ := ownKeyPathOf(was).SigningSeed(root, 1)
		next2, _ := ownKeyPathOf(was).SigningSeed(root, 2)
		clear(root)
		pub := func(seed []byte) string {
			return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
		}
		body, _ := json.Marshal(map[string]string{"name": was.AID, "new_public_key": pub(next1), "new_next_public_key": pub(next2)})
		rec := httptest.NewRecorder()
		o.m.handleRotation(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body))))
		if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), codeTheOwnersNameTheMachinesKey) {
			t.Errorf("the machine's own rotation was answered %d %s, want %s", rec.Code, rec.Body, codeTheOwnersNameTheMachinesKey)
		}
		if now, _ := o.m.DataStore.GetEvents(was.AID); len(now) != len(before) {
			t.Fatalf("the machine added %d events by itself", len(now)-len(before))
		}

		// The owners name the machine's new key, and that key signs.
		code, c, out := o.start(t, `{"new_machine_key":true}`)
		if code != http.StatusOK {
			t.Fatalf("start: %d %s", code, out)
		}
		if !c.NewMachineKey || c.Threshold != 1 || len(c.Invited) != 1 {
			t.Fatalf("a routine rotation's ceremony: %+v", c)
		}
		founder := tokenOf(t, c, o.a.OwnerAID)
		if _, ready := o.founderAccepts(t, founder); !ready {
			t.Fatal("the owner accepted and the routine rotation is not ready")
		}
		o.m.completeCeremonyIfReady(o.ceremony(t))
		_, pending := o.pending(t, founder)
		if pending.Keys[0] != pub(next1) {
			t.Fatalf("the routine rotation lists %s for the machine, want its next generation's key %s", pending.Keys[0], pub(next1))
		}
		if now, _ := o.m.DataStore.GetEvents(was.AID); len(now) != len(before) {
			t.Fatal("the rotation was made before the owner signed")
		}
		if code, out := o.founderSigns(t, founder, 0); code != http.StatusCreated {
			t.Fatalf("the owner's signature did not make the routine rotation: %d %v", code, out)
		}
		o.founderNext++

		ev, owners := o.newest(t)
		_, founderKey, _, _ := o.theFoundersKeys(t, 1)
		if k := stringsIn(t, ev["k"]); !slices.Equal(k, []string{pub(next1), founderKey}) {
			t.Errorf("the routine rotation lists %v, want the machine's new key then the owner's revealed key", k)
		}
		if got := string(ev["kt"]); got != `["1","0"]` {
			t.Errorf("kt %s", got)
		}
		if got := stringsIn(t, ev["n"]); !slices.Equal(got, o.founderPair(t, 2)) {
			t.Errorf("the routine rotation commits to %v, want the owner's next pair and nothing of the machine's", got)
		}
		if len(owners) != 1 || owners[0].AID != o.a.OwnerAID {
			t.Errorf("the routine rotation names the owners %+v", owners)
		}
		events, _ := o.m.DataStore.GetEvents(was.AID)
		if last := events[len(events)-1]; len(last.ControllerSignatures()) != 2 {
			t.Errorf("the routine rotation carries %d signatures, want the machine's new key's and the owner's", len(last.ControllerSignatures()))
		}
		// The machine signs with the new key from now on, and the old key
		// signs nothing.
		now, _ := o.m.DataStore.GetIdentity()
		if now.PublicKey != pub(next1) || now.KeyGeneration != 1 {
			t.Errorf("the machine's record holds %s at generation %d, want the new key at 1", now.PublicKey, now.KeyGeneration)
		}
		seed, err := o.m.identitySigningSeed()
		if err != nil || pub(seed) != pub(next1) {
			t.Errorf("the machine signs daily work with %v (%v), want the new key", seed != nil, err)
		}
	})
}

// jsonFields is an event's JSON as fields.
func jsonFields(t *testing.T, js string) map[string]interface{} {
	t.Helper()
	var out map[string]interface{}
	if err := json.Unmarshal([]byte(js), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestRule10AMachineStopsSigningWhenTheLogDoesNotListItsKey(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	stored, _ := o.m.DataStore.GetEvents(id.AID)
	tip := stored[len(stored)-1]
	committer := o.m.KeriDriver.(eventCommitter)
	founderNext, founderKey, _, _ := o.theFoundersKeys(t, 1)

	// An owners' rotation that names machineKey, signed by each key in by
	// and the owner, as the witnesses would hold it.
	rotationNaming := func(machineKey string, by ed25519.PrivateKey, ownerSigns bool) map[string]interface{} {
		t.Helper()
		ks := theOwnersKeyState{MachineKey: machineKey, Threshold: 1,
			Owners: []anOwnersPlace{{AID: o.a.OwnerAID, Key: founderKey, Next: o.founderPair(t, 2)}}}
		keys, kt, next, nt, anchors, err := ks.rotation()
		if err != nil {
			t.Fatal(err)
		}
		p, err := committer.Prepare(keriengine.PrepareRequest{Name: id.AID, Ilk: "rot", Keys: keys, Kt: kt,
			Next: next, Nt: nt, Anchors: anchors,
			After: &keriengine.Place{SN: tip.SequenceNumber, SAID: eventSAID(t, tip.EventJSON)}})
		if err != nil {
			t.Fatal(err)
		}
		sig := func(k ed25519.PrivateKey, at keri.SignaturePlace) string {
			s, err := keri.EncodeIndexedSignature(ed25519.Sign(k, p.Raw), at)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		sigs := []string{sig(by, keri.SignaturePlace{Index: 0, CurrentOnly: true})}
		if ownerSigns {
			sigs = append(sigs, sig(founderNext, keri.SignaturePlace{Index: 1, Ondex: 0}))
		}
		return map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(p.Raw), "cesr_signatures": sigs}
	}
	witnessesHold := func(beyond ...map[string]interface{}) {
		theWitnessesAreAsked(t, o.m.CoreServer, func(string, []store.EventRecord) ([]map[string]interface{}, error) { return beyond, nil })
	}
	stillSigns := func(what string, refused bool) {
		t.Helper()
		stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine()
		if stopped || (err != nil) != refused {
			t.Fatalf("%s: stopped %v (%v)", what, stopped, err)
		}
		if _, err := o.m.identitySigningSeed(); err != nil {
			t.Fatalf("%s: the machine no longer signs: %v", what, err)
		}
	}

	// The witnesses hold nothing beyond this machine's log.
	witnessesHold()
	stillSigns("nothing beyond", false)

	// They hold the owners' rotation to this machine's own next key.
	root, _ := storedRootSeed(o.m.DataDir)
	next, _ := ownKeyPathOf(id).SigningSeed(root, 1)
	clear(root)
	ownNext := ed25519.NewKeyFromSeed(next)
	witnessesHold(rotationNaming(iacrypto.VerkeyQB64(ownNext.Public().(ed25519.PublicKey)), ownNext, true))
	stillSigns("a rotation that lists a key this machine makes", false)

	// Another machine's key, signed by it alone: not the owners' rotation, and
	// it does not verify.
	other := ed25519.NewKeyFromSeed([]byte("another machine's seed, 32 bytes"))
	otherKey := iacrypto.VerkeyQB64(other.Public().(ed25519.PublicKey))
	witnessesHold(rotationNaming(otherKey, other, false))
	stillSigns("another machine's rotation the owners did not sign", true)

	// The owners' rotation naming another machine: this one stops signing as
	// the organisation, and says so.
	witnessesHold(rotationNaming(otherKey, other, true))
	stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine()
	if !stopped || err != nil {
		t.Fatalf("the owners named another machine and this one did not stop: %v", err)
	}
	if _, err := o.m.identitySigningSeed(); !errors.Is(err, errKeyElsewhere) {
		t.Errorf("the machine still signs as the organisation: %v", err)
	}
	rec := httptest.NewRecorder()
	o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"name":"`+id.AID+`","data":[{"d":"`+id.AID+`"}]}`)))
	if rec.Code != http.StatusConflict {
		t.Errorf("an interaction was answered %d %s, want it refused", rec.Code, rec.Body)
	}
	if now, _ := o.m.DataStore.GetEvents(id.AID); len(now) != len(stored) {
		t.Errorf("the machine added %d events after it stopped", len(now)-len(stored))
	}
	rec = httptest.NewRecorder()
	o.m.handleIdentity(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var said IdentityResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &said)
	if said.NoLongerListed == "" {
		t.Errorf("the machine does not say which event no longer lists it: %s", rec.Body)
	}
	// Asked again, it stays stopped and changes nothing.
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil {
		t.Errorf("asked again: %v %v", stopped, err)
	}
	// The mark is kept with the identity's record, so a restart keeps it, and
	// it is not the hand-over, which is for good.
	if held, _ := o.m.DataStore.GetIdentity(); held.NoLongerListed == "" || held.HandedOver {
		t.Fatalf("the record says no_longer_listed %q, handed_over %v", held.NoLongerListed, held.HandedOver)
	}

	// The owners take this machine back: their next rotation, after the one
	// that named another machine, lists this machine's own next key, which
	// signs it. The machine takes the witnessed events in and signs again.
	away := rotationNaming(otherKey, other, true)
	awayRaw, _ := base64.StdEncoding.DecodeString(away["raw_bytes_b64"].(string))
	var awayEv struct {
		D string `json:"d"`
	}
	_ = json.Unmarshal(awayRaw, &awayEv)
	var founding struct {
		B  []string `json:"b"`
		Bt string   `json:"bt"`
	}
	_ = json.Unmarshal([]byte(stored[0].EventJSON), &founding)
	ownerAt2, ownerKey2, _, _ := o.theFoundersKeys(t, 2)
	backKS := theOwnersKeyState{MachineKey: iacrypto.VerkeyQB64(ownNext.Public().(ed25519.PublicKey)), Threshold: 1,
		Owners: []anOwnersPlace{{AID: o.a.OwnerAID, Key: ownerKey2, Next: o.founderPair(t, 3)}}}
	keys, kt, nextDigests, nt, anchors, err := backKS.rotation()
	if err != nil {
		t.Fatal(err)
	}
	backRaw, err := keri.BuildRotation(keri.RotationInput{Prefix: id.AID, PriorSAID: awayEv.D, SN: tip.SequenceNumber + 2,
		Keys: keys, Isith: kt, NextDigests: nextDigests, Nsith: nt, PriorWitnesses: founding.B, Data: anchors})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(k ed25519.PrivateKey, at keri.SignaturePlace) string {
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(k, backRaw), at)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	back := map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(backRaw), "cesr_signatures": []string{
		signed(ownNext, keri.SignaturePlace{Index: 0, CurrentOnly: true}),
		signed(ownerAt2, keri.SignaturePlace{Index: 1, Ondex: 0})}}

	// Listed again with no signing weight ("0"), which KERI accepts from owners
	// signing outside their devices: the machine's key would sign for nothing,
	// so the machine stays stopped.
	weightlessRaw, err := keri.BuildRotation(keri.RotationInput{Prefix: id.AID, PriorSAID: awayEv.D, SN: tip.SequenceNumber + 2,
		Keys: keys, Isith: json.RawMessage(`["0","1"]`), NextDigests: nextDigests, Nsith: nt, PriorWitnesses: founding.B, Data: anchors})
	if err != nil {
		t.Fatal(err)
	}
	weightlessSig := func(k ed25519.PrivateKey, at keri.SignaturePlace) string {
		sig, err := keri.EncodeIndexedSignature(ed25519.Sign(k, weightlessRaw), at)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	witnessesHold(away, map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(weightlessRaw),
		"cesr_signatures": []string{weightlessSig(ownNext, keri.SignaturePlace{Index: 0, CurrentOnly: true}),
			weightlessSig(ownerAt2, keri.SignaturePlace{Index: 1, Ondex: 0})}})
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil {
		t.Fatalf("listed with no signing weight: %v %v", stopped, err)
	}
	if held, _ := o.m.DataStore.GetIdentity(); held.NoLongerListed == "" {
		t.Fatal("the machine signs again where its owners listed its key with no signing weight")
	}
	if _, err := o.m.identitySigningSeed(); err == nil {
		t.Fatal("the machine signs again where its owners listed its key with no signing weight")
	}

	witnessesHold(away, back)
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil {
		t.Fatalf("the owners listed this machine again: %v %v", stopped, err)
	}
	held, _ := o.m.DataStore.GetIdentity()
	if held.NoLongerListed != "" || held.KeyGeneration != 1 || held.EventCount != len(stored)+2 {
		t.Fatalf("the record after the owners listed this machine again: %+v", held)
	}
	if seed, err := o.m.identitySigningSeed(); err != nil {
		t.Fatalf("the machine does not sign again: %v", err)
	} else if !ed25519.NewKeyFromSeed(seed).Equal(ownNext) {
		t.Fatal("the machine signs with a key other than the one its owners listed")
	}
	rec = httptest.NewRecorder()
	o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"name":"`+id.AID+`","data":[{"d":"`+id.AID+`"}]}`)))
	if rec.Code/100 != 2 {
		t.Errorf("an interaction after the machine was listed again was answered %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	o.m.handleIdentity(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	said = IdentityResponse{}
	_ = json.Unmarshal(rec.Body.Bytes(), &said)
	if said.NoLongerListed != "" {
		t.Errorf("the identity route still says the machine is no longer listed: %s", rec.Body)
	}
}

// A machine that signed interactions after the owners' newest rotation, as a
// lost or taken machine may, reads the owners' rotation that supersedes them
// (rule 12) and stops; and should the owners list it again, it sets those
// interactions aside, never deleting them, and signs on the witnessed log.
func TestRule10AMachineReadsTheRotationThatSupersedesItsInteractions(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	inception, _ := o.m.DataStore.GetEvents(id.AID)
	rec := httptest.NewRecorder()
	o.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"name":"`+id.AID+`","data":[{"d":"`+id.AID+`"}]}`)))
	if rec.Code/100 != 2 {
		t.Fatalf("the machine could not sign an interaction: %d %s", rec.Code, rec.Body)
	}
	stored, _ := o.m.DataStore.GetEvents(id.AID)
	if len(stored) != 2 || stored[1].EventType != "ixn" {
		t.Fatalf("the machine holds %d events", len(stored))
	}
	var founding struct {
		D string   `json:"d"`
		B []string `json:"b"`
	}
	_ = json.Unmarshal([]byte(inception[0].EventJSON), &founding)

	// A rotation the owners signed at sn after prior, naming machine (signed
	// by it at place 0) with the founding owner's key of generation gen.
	rotation := func(sn int, prior string, machine ed25519.PrivateKey, gen uint32) (map[string]interface{}, string) {
		t.Helper()
		ownerAt, ownerKey, _, _ := o.theFoundersKeys(t, gen)
		ks := theOwnersKeyState{MachineKey: iacrypto.VerkeyQB64(machine.Public().(ed25519.PublicKey)), Threshold: 1,
			Owners: []anOwnersPlace{{AID: o.a.OwnerAID, Key: ownerKey, Next: o.founderPair(t, gen+1)}}}
		keys, kt, next, nt, anchors, err := ks.rotation()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := keri.BuildRotation(keri.RotationInput{Prefix: id.AID, PriorSAID: prior, SN: sn,
			Keys: keys, Isith: kt, NextDigests: next, Nsith: nt, PriorWitnesses: founding.B, Data: anchors})
		if err != nil {
			t.Fatal(err)
		}
		sign := func(k ed25519.PrivateKey, at keri.SignaturePlace) string {
			sig, err := keri.EncodeIndexedSignature(ed25519.Sign(k, raw), at)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		return map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signatures": []string{
			sign(machine, keri.SignaturePlace{Index: 0, CurrentOnly: true}), sign(ownerAt, keri.SignaturePlace{Index: 1, Ondex: 0})}}, ev.SAID
	}
	var asked []store.EventRecord
	witnessesHold := func(beyond ...map[string]interface{}) {
		theWitnessesAreAsked(t, o.m.CoreServer, func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
			asked = held
			return beyond, nil
		})
	}

	// The owners' rotation names another machine at place 1, in the
	// interaction's place.
	other := ed25519.NewKeyFromSeed([]byte("another machine's seed, 32 bytes"))
	away, awayD := rotation(1, founding.D, other, 1)
	witnessesHold(away)
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); !stopped || err != nil {
		t.Fatalf("the owners' rotation superseding this machine's interaction did not stop it: %v %v", stopped, err)
	}
	if len(asked) != 1 {
		t.Fatalf("the witnesses were asked beyond %d events, want the newest establishment event's place", len(asked))
	}

	// The owners list this machine again, with its own next key.
	root, _ := storedRootSeed(o.m.DataDir)
	next, _ := ownKeyPathOf(id).SigningSeed(root, 1)
	clear(root)
	ownNext := ed25519.NewKeyFromSeed(next)
	back, _ := rotation(2, awayD, ownNext, 2)
	witnessesHold(away, back)
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil {
		t.Fatalf("the owners listed this machine again: %v %v", stopped, err)
	}
	now, _ := o.m.DataStore.GetEvents(id.AID)
	if len(now) != 3 || now[1].EventType != "rot" || now[2].EventType != "rot" {
		t.Fatalf("the log kept here after the owners listed this machine again holds %d events", len(now))
	}
	aside, _ := o.m.DataStore.SupersededEvents(id.AID)
	if len(aside) != 1 || aside[0].EventType != "ixn" {
		t.Fatalf("the superseded interaction was not set aside: %+v", aside)
	}
	if _, err := o.m.identitySigningSeed(); err != nil {
		t.Fatalf("the machine does not sign again: %v", err)
	}
}

// A hand-over is for good: an identity whose keys were handed to its owners is
// never marked or started again by the check, whatever the witnesses hold.
func TestRule10AHandOverIsNotClearedByTheWitnessedLog(t *testing.T) {
	o := aFoundedOrganisation(t)
	id, _ := o.m.DataStore.GetIdentity()
	id.HandedOver = true
	if err := o.m.DataStore.SaveIdentity(*id); err != nil {
		t.Fatal(err)
	}
	asked := false
	theWitnessesAreAsked(t, o.m.CoreServer, func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		asked = true
		return nil, nil
	})
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil || asked {
		t.Fatalf("a handed-over identity was checked: %v %v asked %v", stopped, err, asked)
	}
	if held, _ := o.m.DataStore.GetIdentity(); !held.HandedOver || held.NoLongerListed != "" {
		t.Fatalf("the record: %+v", held)
	}
}

func TestRule11AnOrganisationIsFoundedOnlyByTheExchange(t *testing.T) {
	// The core's own inception routes are refused on a machine, and not on a
	// person's device.
	for _, kind := range []devicekind.Kind{devicekind.Machine, devicekind.PersonsDevice} {
		s := aFreshCoreOfKind(t, kind)
		for path, h := range map[string]http.HandlerFunc{"/api/inception": s.handleInception, "/api/inception/hybrid": s.handleHybridInception} {
			rec := httptest.NewRecorder()
			h(rec, ownerRequest(http.MethodPost, path, strings.NewReader(`{}`), s))
			refused := rec.Code == http.StatusConflict && strings.Contains(rec.Body.String(), codeNotOnThisKindOfDevice)
			if refused != (kind == devicekind.Machine) {
				t.Errorf("%s on %s: %d %s", path, kind, rec.Code, rec.Body.String())
			}
		}
	}

	// No owner is sealed onto an identity whose founding does not list its
	// key: once a machine is founded, a founding invite seals nobody, even
	// with no owner sealed.
	m, owner, _, _ := anHonestFounding(t)
	if err := os.Remove(filepath.Join(m.DataDir, ownerAuthorityFile)); err != nil {
		t.Fatal(err)
	}
	other, _, err := owner.mintAMachineOwnerIdentity("other", machineKindIndividual)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.sealTheFirstOwner(SignerAcceptance{PairwiseAID: other, PublicKey: "DKEY"})
	if !errors.Is(err, ErrAnOwnerIsSealed) {
		t.Fatalf("a founding invite sealed an owner onto a founded machine: %v", err)
	}
	if _, err := m.sealedOwnerAuthority(); !errors.Is(err, errNoOwnerSealed) {
		t.Fatalf("something was sealed: %v", err)
	}
}

func TestRule12AMachineWithNoBackupIsReplacedThroughTheOwners(t *testing.T) {
	o := aTwoOfThreeOrganisation(t)
	_, before := o.newest(t)
	w, offer := o.replacedByTwoOfThree(t)

	// The waiting machine records the organisation, its offered key in force
	// at generation 0, at the exchange's index and through its salt.
	id, err := w.m.DataStore.GetIdentity()
	if err != nil || id == nil || id.AID != o.a.MachineAID {
		t.Fatalf("the new machine holds %+v (%v), not the organisation", id, err)
	}
	if id.PublicKey != offer.PublicKey || id.KeyGeneration != 0 {
		t.Fatalf("the new machine's key in force is %s at %d, want the offered %s at 0", id.PublicKey, id.KeyGeneration, offer.PublicKey)
	}
	if len(id.FoundingSalt) != backup.FoundingSaltSize || id.DerivationIndex <= 0 {
		t.Fatalf("the new machine keeps no founding salt (%d bytes) or index (%d)", len(id.FoundingSalt), id.DerivationIndex)
	}
	if seed, err := w.m.identitySigningSeed(); err != nil ||
		iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) != offer.PublicKey {
		t.Fatalf("the new machine does not sign with the key it offered: %v", err)
	}

	// The owners' rotation: the offered key first, the two who took part at
	// their new keys and pairs, deviceA carried with the key and pair the log
	// listed, and the threshold unchanged.
	ev, owners := w.newest(t)
	_, founderKey, _, _ := o.theFoundersKeys(t, w.founderNext)
	ensureListed(t, "the keys", stringsIn(t, ev["k"]),
		[]string{offer.PublicKey, founderKey, before[1].Key, o.people[deviceC][o.next[deviceC]].key()})
	ensureListed(t, "the signing weights", stringsIn(t, ev["kt"]), []string{"1", "0", "0", "0"})
	if len(owners) != 3 || owners[0].AID != o.a.OwnerAID || owners[1].AID != deviceA || owners[2].AID != deviceC {
		t.Fatalf("the owners after: %+v", owners)
	}
	if !slices.Equal(owners[1].Next, before[1].Next) {
		t.Fatalf("deviceA, carried forward, is listed with the pair %v, not the log's %v", owners[1].Next, before[1].Next)
	}
	if inForce, err := theOwnersThresholdInForce(ev["nt"], 3); err != nil || inForce != 2 {
		t.Fatalf("the threshold after is %d (%v), want 2", inForce, err)
	}

	// The new machine signs the organisation's daily work alone.
	rec := httptest.NewRecorder()
	w.m.handleInteract(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(
		`{"name":"`+id.AID+`","data":[{"d":"`+id.AID+`"}]}`)))
	if rec.Code >= 300 {
		t.Fatalf("the new machine could not sign an interaction: %d %s", rec.Code, rec.Body)
	}
	// And the old one, once it reads the owners' rotation, stops.
	events, _ := w.m.DataStore.GetEvents(id.AID)
	theRotation := w.m.kelToPresent(id.AID)[len(events)-2]
	theWitnessesAreAsked(t, o.m.CoreServer, func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return []map[string]interface{}{theRotation}, nil
	})
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); !stopped || err != nil {
		t.Fatalf("the old machine did not stop once its owners named another: %v", err)
	}
}

// Rule 13: every rule above holds as keripy, KERI's reference implementation,
// judges it, and as this core's witness service does (keripy_judges_a_log_test.go;
// the witness service's judgement runs even where keripy is not installed).
// The logs are the ones this code makes through its routes; the refusals are those logs with signatures taken
// away, or rotations the machine or some of the owners would have to make
// themselves. The replacement that supersedes a thief's interaction is judged
// in TestAMachineIsReplacedThroughARealWitnessAndTheOwnersPhone, where a real
// witness holds it.
func TestRule13WhatAKeyLogShowsHoldsAsKeripyJudgesIt(t *testing.T) {
	var cases []aJudgedCase
	accepted := func(t *testing.T, label, why string, log []anEvent) {
		cases = append(cases, anOrganisationsCase(t, "organisation/"+label, why, log, false))
	}
	refused := func(t *testing.T, label, why string, log []anEvent) {
		cases = append(cases, anOrganisationsCase(t, "organisation/"+label, why, log, true))
	}
	logOf := func(t *testing.T, o *anOrganisation) []anEvent {
		return theLogServed(t, o.m.kelToPresent(o.a.MachineAID))
	}
	current := keri.SignaturePlace{Index: 0, CurrentOnly: true}

	t.Run("one owner", func(t *testing.T) {
		// One owner: the founding, a routine change of the machine's key, and
		// the machine trying to rotate without the owner.
		o := aFoundedOrganisation(t)
		founding := logOf(t, o)
		accepted(t, "founding", "the founding the owner's device anchors, the machine signing", founding)
		o.aPerson(deviceA, 30) // somebody else's keys
		somebody := ed25519.NewKeyFromSeed(seedOf(77))
		alone := o.aRotation(t, aChange{keys: []string{o.theMachinesKey(t), iacrypto.VerkeyQB64(somebody.Public().(ed25519.PublicKey))},
			kt: `["1","0"]`, nt: `"1"`, next: o.pairOf(t, deviceA, 1), owners: []string{deviceC}})
		refused(t, "machine-rotates-alone", "the machine names somebody else the only owner, revealing no owner's key",
			then(founding, anEventOf(alone, signedAtPlace(t, o.theMachinesSigningKey(t), alone, current),
				signedAtPlace(t, somebody, alone, keri.SignaturePlace{Index: 1, CurrentOnly: true}))))
		o.aRoutineRotation(t, o.a.OwnerAID)
		routine := logOf(t, o)
		accepted(t, "routine-machine-key", "the owner names the machine's new key, and both sign", routine)
		refused(t, "routine-machine-key-machine-alone", "the same rotation, the machine's new key signing alone",
			then(routine[:1], withSignaturesAt(t, routine[1], 0)))
		refused(t, "routine-machine-key-owner-alone", "the same rotation, the owner signing alone",
			then(routine[:1], withSignaturesAt(t, routine[1], 1)))
	})

	t.Run("two of two", func(t *testing.T) {
		// Two of two: both owners sign, and one of them is not enough.
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, 2)
		o.aRoutineRotation(t, deviceC, o.a.OwnerAID)
		both := logOf(t, o)
		accepted(t, "two-of-two", "two owners at a threshold of two name the machine's new key and both sign", both)
		refused(t, "two-of-two-one-owner", "the same rotation without the second owner's signature",
			then(both[:2], withSignaturesAt(t, both[2], 0, 1)))
	})

	t.Run("one of two", func(t *testing.T) {
		// One of two: the founding owner acts alone and the other is carried
		// forward with the key and pair the log lists; later the carried owner
		// acts alone with that pair.
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, 1)
		beforeCarrying := logOf(t, o)
		o.aRoutineRotation(t, o.a.OwnerAID)
		carried := logOf(t, o)
		accepted(t, "one-of-two-an-owner-carried", "the founding owner alone at one of two, the other owner carried forward", carried)
		o.aRoutineRotation(t, deviceC)
		accepted(t, "the-carried-owner-rotates-later", "the carried owner alone, revealing the key its carried pair commits to", logOf(t, o))

		// A present owner who meets the threshold alone could commit the absent
		// owner to a pair of somebody else's (KERI lets owners who meet the
		// threshold name any next keys). The owner's device refuses to sign that
		// (TestRule06NobodyButAnOwnerChangesTheirPlace); keripy shows what it
		// would do: the absent owner could never act again.
		o.aPerson(deviceA, 30) // somebody else's keys
		carriedEv := jsonFields(t, string(rawOf(t, carried[2].RawB64)))
		machineNow := o.theMachinesKeyAt(t, 1)
		keys := []string{carriedEv["k"].([]interface{})[0].(string), carriedEv["k"].([]interface{})[1].(string), o.people[deviceC][0].key()}
		altered := aRotationAfter(t, o, beforeCarrying[1], keys, `["1","0","0"]`, asJSON(carriedEv["nt"]),
			append(o.founderPair(t, 3), o.pairOf(t, deviceA, 1)...))
		// The founding owner revealed generation 1 bringing deviceC in, so
		// reveals 2 here.
		founderNow, founderKey, _, _ := o.theFoundersKeys(t, 2)
		if founderKey != keys[1] || iacrypto.VerkeyQB64(machineNow.Public().(ed25519.PublicKey)) != keys[0] {
			t.Fatalf("the keys signing are not the keys listed: %v", keys)
		}
		alteredEv := anEventOf(altered, signedAtPlace(t, machineNow, altered, current),
			signedAtPlace(t, founderNow, altered, keri.SignaturePlace{Index: 1, Ondex: 0}))
		accepted(t, "one-of-two-a-carried-pair-altered", "a rotation no owner's device signs: the present owner commits the absent one to another pair",
			then(beforeCarrying, alteredEv))
		afterAltered := aRotationAfter(t, o, alteredEv, []string{keys[0], keys[1], o.people[deviceC][1].key()}, `["1","0","0"]`,
			asJSON(carriedEv["nt"]), append(o.founderPair(t, 3), o.pairOf(t, deviceC, 2)...))
		// The same rotation by the absent owner, built and signed the same
		// way after the rotation the owners' devices did sign, is accepted:
		// what keripy refuses below is the altered pair, not how it is made.
		control := aRotationAfter(t, o, carried[2], []string{keys[0], keys[1], o.people[deviceC][1].key()}, `["1","0","0"]`,
			asJSON(carriedEv["nt"]), append(o.founderPair(t, 3), o.pairOf(t, deviceC, 2)...))
		accepted(t, "the-carried-owner-rotates-after-the-owners-rotation", "the absent owner's rotation, after the rotation that carried them",
			then(carried, anEventOf(control, signedAtPlace(t, machineNow, control, current),
				signedAtPlace(t, o.people[deviceC][1].priv(), control, keri.SignaturePlace{Index: 2, Ondex: 2}))))
		refused(t, "the-altered-owner-cannot-rotate", "after it, the absent owner reveals the key its own pair committed to",
			then(beforeCarrying, alteredEv, anEventOf(afterAltered, signedAtPlace(t, machineNow, afterAltered, current),
				signedAtPlace(t, o.people[deviceC][1].priv(), afterAltered, keri.SignaturePlace{Index: 2, Ondex: 2}))))
	})

	t.Run("two of three", func(t *testing.T) {
		// Two of three, and a machine with no backup replaced by two of them with
		// the third carried forward.
		o := aTwoOfThreeOrganisation(t)
		accepted(t, "two-of-three", "a third owner brought in at a threshold of two", logOf(t, o))
		w, _ := o.replacedByTwoOfThree(t)
		replaced := theLogServed(t, w.m.kelToPresent(o.a.MachineAID))
		accepted(t, "replacement-two-of-three-an-owner-carried", "two of three owners name a waiting machine's key, the third carried", replaced)
		refused(t, "replacement-one-owner-below-the-threshold", "the same rotation with one owner's signature",
			then(replaced[:len(replaced)-1], withSignaturesAt(t, replaced[len(replaced)-1], 0, 1)))
	})

	t.Run("removing an owner", func(t *testing.T) {
		// Removing an owner: the owner who stays meets one of two alone.
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, 1)
		o.removed(t, deviceC)
		accepted(t, "removing-an-owner", "the owner who stays removes the other at one of two", logOf(t, o))
	})

	t.Run("removing an earlier owner", func(t *testing.T) {
		// Pat, brought in after the founding owner, removes them, alone at
		// one of one, through the real routes and Pat's own phone. Pat's key
		// moves from place 2 of the keys to place 1, and the digest it opens
		// stays at place 2 of the event before: the phone's Identity Agent
		// places its signature at index 1, ondex 2.
		o := aFoundedOrganisation(t)
		org := o.servedOnItsSite(t)
		aid := o.a.MachineAID
		pat := adoptingOwner(t)
		_, c, body := o.start(t, `{"invite":["Pat"],"threshold":1}`)
		if c == nil {
			t.Fatal(body)
		}
		founderTok, patTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "Pat")
		aPhoneRedeems(t, o.owner, org.URL, aid, founderTok)
		patAID, _ := aPhoneRedeems(t, pat, org.URL, aid, patTok)["owner_aid"].(string)
		o.m.completeCeremonyIfReady(o.ceremony(t))
		if code, out := aPhoneSigns(t, pat, org.URL, patTok, 1); code != http.StatusAccepted {
			t.Fatalf("Pat's signature bringing them in: %d %s", code, out)
		}
		if code, out := aPhoneSigns(t, o.owner, org.URL, founderTok, 1); code != http.StatusCreated {
			t.Fatalf("the founding owner's signature bringing Pat in: %d %s", code, out)
		}

		_, c, body = o.start(t, `{"remove":["`+o.a.OwnerAID+`"]}`)
		if c == nil {
			t.Fatal(body)
		}
		tok := tokenOf(t, c, patAID)
		aPhoneRedeems(t, pat, org.URL, aid, tok)
		o.m.completeCeremonyIfReady(o.ceremony(t))
		code, out, at := aPhoneSignsAt(t, pat, org.URL, tok, 1)
		if code != http.StatusCreated {
			t.Fatalf("Pat's signature removing the founding owner did not make the rotation: %d %s", code, out)
		}
		if at.Index != 1 || at.Ondex != 2 || at.CurrentOnly {
			t.Fatalf("Pat's phone placed its signature at %+v, want index 1 (its new place) opening ondex 2 (its place before)", at)
		}
		if _, owners := o.newest(t); len(owners) != 1 || owners[0].AID != patAID {
			t.Fatalf("the log names %+v, want Pat alone", owners)
		}
		accepted(t, "removing-an-earlier-owner", "the owner brought in second removes the founding owner: its signature at index 1, ondex 2", logOf(t, o))
	})

	t.Run("a hand-over", func(t *testing.T) {
		// A hand-over: the owners alone, and the machine no longer signs.
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		machine := o.theMachinesSigningKey(t)
		o.handedOver(t, deviceC)
		handedOver := logOf(t, o)
		accepted(t, "hand-over", "one rotation the owners sign, listing no machine key", handedOver)
		tip := parsedEvent(t, handedOver[len(handedOver)-1].RawB64)
		ixn, err := keri.BuildInteraction(keri.InteractionInput{Prefix: o.a.MachineAID, PriorSAID: tip.SAID, SN: int(tip.SN) + 1})
		if err != nil {
			t.Fatal(err)
		}
		refused(t, "machine-signs-after-a-hand-over", "the machine's key signs an interaction after the hand-over",
			then(handedOver, anEventOf(ixn, signedAtPlace(t, machine, ixn, current))))
	})

	t.Run("a restore", func(t *testing.T) {
		// A restore by the founding owner's words at one of two, the other owner
		// carried, as the machine being restored builds it and the device signs.
		o := aFoundedOrganisation(t)
		o.aPerson(deviceC, 20)
		o.bringIn(t, deviceC, 1)
		restoring := logOf(t, o)
		r := o.aRestoresRotation(t)
		events, kel, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
		if err != nil {
			t.Fatal(err)
		}
		root, err := storedRootSeed(o.owner.DataDir)
		if err != nil {
			t.Fatal(err)
		}
		ownerKey, at, err := theOwnersKeyForTheRotation(r.raw, root, o.a.MachineAID, o.a.OwnerAID, events, kel, newest)
		clear(root)
		if err != nil {
			t.Fatalf("the founding owner's device would not sign the restore's rotation: %v", err)
		}
		restored := anEventOf(r.raw, signedAtPlace(t, r.newMachine, r.raw, current), signedAtPlace(t, ownerKey, r.raw, keri.SignaturePlace{Index: at.Index, Ondex: at.Ondex, CurrentOnly: at.CurrentOnly}))
		zero(ownerKey)
		accepted(t, "restore-an-owner-carried", "the restored machine's new key and the founding owner sign, the other owner carried",
			then(restoring, restored))
	})

	if t.Failed() {
		return
	}
	keripyJudges(t, organisationCases, cases)
}

// The witnessing pass reads the witnessed log for this at most once every
// theMachineIsListedEvery, since each read asks every witness.
func TestTheWitnessingPassAsksWhetherTheMachineIsListedAtMostSoOften(t *testing.T) {
	o := aFoundedOrganisation(t)
	reads := 0
	theWitnessesAreAsked(t, o.m.CoreServer, func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		reads++
		return nil, nil
	})
	now := time.Now().Add(time.Hour) // after any pass the server ran itself
	was := witnessClock
	witnessClock = func() time.Time { return now }
	t.Cleanup(func() { witnessClock = was })
	o.m.checkTheMachineIsListedIfDue()
	o.m.checkTheMachineIsListedIfDue()
	if reads != 1 {
		t.Fatalf("read %d times in one moment, want once", reads)
	}
	now = now.Add(theMachineIsListedEvery)
	o.m.checkTheMachineIsListedIfDue()
	if reads != 2 {
		t.Fatalf("read %d times after the wait, want twice", reads)
	}
}

// theWitnessesAreAsked has s read what its witnesses hold beyond its own log
// through beyond, once s's background work has ended. The founding starts the
// machine's own witnessing pass, which ends by asking the witnesses whether
// the machine is still listed, and hands its log to its witnesses in the
// background, which can start a pass again. Left running, a pass asks through
// beyond while the test does, and what the test counts or answers is no
// longer only its own. The background work is refused from here on.
func theWitnessesAreAsked(t *testing.T, s *CoreServer, beyond func(string, []store.EventRecord) ([]map[string]interface{}, error)) {
	t.Helper()
	if !s.endBackground(backgroundStopWait) {
		t.Fatal("the machine's background work did not end")
	}
	s.witnessedBeyondFor = beyond
}

// theMachinesSigningKey is the key the machine signs as the organisation with.
func (o *anOrganisation) theMachinesSigningKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	seed, err := o.m.identitySigningSeed()
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// aRoutineRotation is a routine change of the machine's key through the
// owners' ceremony, the owners named taking part and the rest carried.
func (o *anOrganisation) aRoutineRotation(t *testing.T, taking ...string) {
	t.Helper()
	_, before := o.newest(t)
	code, c, body := o.start(t, `{"new_machine_key":true}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	tokens := map[string]string{}
	for _, aid := range taking {
		tokens[aid] = tokenOf(t, c, aid)
		if aid == o.a.OwnerAID {
			o.founderAccepts(t, tokens[aid])
		} else {
			o.personAccepts(t, aid, tokens[aid])
		}
	}
	o.m.completeCeremonyIfReady(o.ceremony(t))
	placeOf := func(aid string) int {
		for i, owner := range before {
			if owner.AID == aid {
				return i
			}
		}
		t.Fatalf("%s is not an owner", aid)
		return -1
	}
	for i, aid := range taking {
		var code int
		var out map[string]any
		if aid == o.a.OwnerAID {
			code, out = o.founderSigns(t, tokens[aid], placeOf(aid))
		} else {
			code, out = o.personSigns(t, aid, tokens[aid], placeOf(aid))
		}
		if want := map[bool]int{true: http.StatusCreated, false: http.StatusAccepted}[i == len(taking)-1]; code != want {
			t.Fatalf("%s's signature: %d %v, want %d", aid, code, out, want)
		}
	}
	for _, aid := range taking {
		if aid == o.a.OwnerAID {
			o.founderNext++
		} else {
			o.next[aid]++
		}
	}
}

// theMachinesKeyAt is the machine's key at generation g of its derivation.
func (o *anOrganisation) theMachinesKeyAt(t *testing.T, g int) ed25519.PrivateKey {
	t.Helper()
	id, err := o.m.DataStore.GetIdentity()
	if err != nil || id == nil {
		t.Fatal(err)
	}
	root, err := storedRootSeed(o.m.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	seed, err := ownKeyPathOf(id).SigningSeed(root, g)
	if err != nil {
		t.Fatal(err)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// aRotationAfter is a rotation of the organisation after the event prior,
// naming the founding owner and deviceC.
func aRotationAfter(t *testing.T, o *anOrganisation, prior anEvent, keys []string, kt, nt string, next []string) []byte {
	t.Helper()
	ev := parsedEvent(t, prior.RawB64)
	var seals []json.RawMessage
	for _, owner := range []string{o.a.OwnerAID, deviceC} {
		seal, err := ownerAnchorSeal(owner)
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, seal)
	}
	events, _ := o.m.DataStore.GetEvents(o.a.MachineAID)
	first := parsedEvent(t, events[0].RawBytesB64)
	toad := 1
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: o.a.MachineAID, Keys: keys, PriorSAID: ev.SAID, SN: int(ev.SN) + 1,
		NextDigests: next, Isith: json.RawMessage(kt), Nsith: json.RawMessage(nt), PriorWitnesses: first.Witnesses, Toad: &toad, Data: seals})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func rawOf(t *testing.T, b64 string) []byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parsedEvent(t *testing.T, b64 string) *keri.Event {
	t.Helper()
	ev, err := keri.ParseEvent(rawOf(t, b64))
	if err != nil {
		t.Fatal(err)
	}
	return ev
}
