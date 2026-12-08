package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/login"
)

// An owner named now who takes part in a rotation reveals the key the log
// committed to for them, and the rotation lists a new pair at their place.
// That pair is theirs only where they said so: each one signs, with the key
// they reveal, the binding statement naming the organisation, the event the
// change starts from, the ceremony, that key and the pair (ADR-087
// Amendment 6, rule 6). An owner's device signs a rotation only where every
// other owner it reveals has one, and the key and pair listed are the ones
// that statement names.

// aRevealingOwnersStatement is the statement aid's device signs with the key
// it reveals, binding next as the pair after it, at at.
func aRevealingOwnersStatement(t *testing.T, aid string, reveals aSigner, next []string, at aBindingPlace) aRevealingOwner {
	t.Helper()
	statement, err := anOwnersBindingStatement{Organisation: at.Organisation, PriorSAID: at.PriorSAID, PriorSN: at.PriorSN,
		OwnerAID: aid, OwnerKey: reveals.key(), OwnerNextDigest: next[0], OwnerNextPostQuantumDigest: next[1],
		Ceremony: at.Ceremony}.text()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := login.SignString(string(statement), reveals.seed)
	if err != nil {
		t.Fatal(err)
	}
	return aRevealingOwner{AID: aid, anOwnersBinding: anOwnersBinding{Statement: string(statement), Signature: sig}}
}

// askTheDeviceWithTheRevealed asks the founder's device to sign raw at
// threshold, with revealed as the statements the terms gave for the other
// owners it reveals. It answers the refusal code too.
func askTheDeviceWithTheRevealed(t *testing.T, r http.Handler, token string, raw []byte, threshold int, revealed []aRevealingOwner) (aDevicesAnswer, string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{"invite_token": token, "raw_b64": base64.StdEncoding.EncodeToString(raw),
		"threshold": threshold, "revealed": revealed})
	w := theDeviceAnswers(r, b)
	a := aDevicesAnswer{code: w.Code, body: w.Body.String()}
	var out struct {
		Sig string `json:"signature_b64"`
		anOwnersSignaturePlace
	}
	if json.Unmarshal(w.Body.Bytes(), &out) == nil {
		a.sig, _ = base64.StdEncoding.DecodeString(out.Sig)
		a.at = out.anOwnersSignaturePlace
	}
	return a, w.Header().Get("Refusal-Code")
}

// The founder and C own the organisation, 1 of 2. C's device signed a
// rotation from this event that revealed C's next key, and the machine kept
// it back, so it knows that key. It now asks the founder's device to sign a
// rotation that reveals C's key and lists, at C's place, a pair C never
// bound (deviceA's keys stand for keys the machine made). The founder meets
// the prior next threshold alone and the machine meets the signing threshold
// alone, so without the check C's signature would never be needed, and the
// machine's pair alone would meet the next threshold after it. Fails with
// the check switched off: the founder's device signs it.
func TestAnOwnerWhoRevealsAKeyIsListedOnlyWithThePairTheyBound(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.aPerson(deviceA, 40) // stands for keys the machine made
	o.bringIn(t, deviceC, 1)
	machine := o.theMachinesKey(t)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	c := o.people[deviceC]
	machinesPair := o.pairOf(t, deviceA, 1)
	cPair := o.pairOf(t, deviceC, 2)
	change := func(cNext []string) []byte {
		return o.aRotation(t, aChange{keys: []string{machine, founder2, c[1].key()}, kt: `["1","0","0"]`,
			next: append(o.founderPair(t, 3), cNext...), nt: nested1Of2, owners: []string{o.a.OwnerAID, deviceC}})
	}
	// The chain first: signed by the machine and by the founder's revealed
	// key alone, the rotation giving C's place to the machine's pair is a
	// valid event of the log, as keri-go's validator (in this core's witness
	// service) and keripy judge it. So the founder's device signing it is the
	// only thing between the machine and that rotation.
	o.theRotationStandsWithTheMachineAndTheFounder(t, change(machinesPair), 2)

	r := o.theFoundersDevice(t, "tok5")
	at := o.thePlaceOfTheNextChange(t)
	elsewhere := at
	elsewhere.Ceremony = "another-ceremony"

	for name, tc := range map[string]struct {
		raw      []byte
		revealed []aRevealingOwner
	}{
		"C's place given a pair C never bound, and no statement from C": {change(machinesPair), nil},
		"C's statement binds C's own pair, and the rotation lists another": {change(machinesPair),
			[]aRevealingOwner{aRevealingOwnersStatement(t, deviceC, c[1], cPair, at)}},
		"the statement binding the machine's pair is signed by a key C does not reveal": {change(machinesPair),
			[]aRevealingOwner{aRevealingOwnersStatement(t, deviceC, o.people[deviceA][0], machinesPair, at)}},
		"C's statement was made in another ceremony": {change(cPair),
			[]aRevealingOwner{aRevealingOwnersStatement(t, deviceC, c[1], cPair, elsewhere)}},
	} {
		a, code := askTheDeviceWithTheRevealed(t, r, "tok5", tc.raw, 1, tc.revealed)
		if a.code != http.StatusConflict || code != refusedAsARevealingOwnerUnbound {
			t.Errorf("%s: answered %d (%q) %s, want 409 %s", name, a.code, code, a.body, refusedAsARevealingOwnerUnbound)
		}
	}

	// With C's own statement for the pair listed, it is signed.
	raw := change(cPair)
	a, code := askTheDeviceWithTheRevealed(t, r, "tok5", raw, 1,
		[]aRevealingOwner{aRevealingOwnersStatement(t, deviceC, c[1], cPair, at)})
	if a.code != http.StatusOK || !a.signedWith(founder2, raw) {
		t.Fatalf("the rotation C bound their pair for was not signed: %d (%q) %s", a.code, code, a.body)
	}
}

// The same on the restore route: a recovery rotation that reveals an owner
// other than the one restoring is refused, because no statement of theirs
// comes with a restore. Fails with the check switched off: the founding
// owner's device signs it.
func TestARestoreRevealsNoOwnerButTheOneRestoring(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.aPerson(deviceA, 40) // stands for keys the machine made
	o.bringIn(t, deviceC, 1)
	machine := o.theMachinesKey(t)
	_, founder2, _, _ := o.theFoundersKeys(t, 2)
	raw := o.aRotation(t, aChange{keys: []string{machine, founder2, o.people[deviceC][1].key()}, kt: `["1","0","0"]`,
		next: append(o.founderPair(t, 3), o.pairOf(t, deviceA, 1)...), nt: nested1Of2, owners: []string{o.a.OwnerAID, deviceC}})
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
		t.Fatal("the founding owner's device signed a recovery rotation that gives C's place to a pair C never bound")
	}
	var refused *restoreRefusal
	if !errors.As(err, &refused) || refused.Code != refusedAsARevealingOwnerUnbound {
		t.Errorf("refused with %v, want %s", err, refusedAsARevealingOwnerUnbound)
	}
	// The honest recovery rotation, C carried, is still signed.
	honest := o.aRestoresRotation(t)
	if key, _, err := theOwnersKeyForTheRotation(honest.raw, root, o.a.MachineAID, o.a.OwnerAID, events, kel, newest); err != nil {
		t.Errorf("the honest recovery rotation was refused: %v", err)
	} else {
		zero(key)
	}
}

// The organisation's Identity Agent checks an owner named now's statement
// when they hand in their keys, and serves it with the terms. One signed by
// another key than the one they reveal, or binding other keys than the ones
// they hand in, is refused there and then. Fails with the check switched off:
// the statement of an owner named now is neither checked nor served.
func TestTheOrganisationChecksAndServesTheStatementOfAnOwnerWhoReveals(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	code, c, body := o.start(t, `{"invite":["C"],"threshold":1}`)
	if code != http.StatusOK {
		t.Fatalf("start: %d %s", code, body)
	}
	founderTok, cTok := tokenOf(t, c, o.a.OwnerAID), tokenOf(t, c, "C")
	key, pub, next, pq := o.theFoundersKeys(t, o.founderNext)
	nextDigest, _ := keri.NextDigest(next)
	at := o.thePlaceOfTheNextChange(t)
	founder := aSigner{seed: key.Seed()}
	if founder.key() != pub {
		t.Fatal("the founding owner's key is not the one its seed makes")
	}
	for name, st := range map[string]aRevealingOwner{
		"signed by another key": aRevealingOwnersStatement(t, o.a.OwnerAID, o.people[deviceC][0], []string{nextDigest, pq}, at),
		"binding another pair":  aRevealingOwnersStatement(t, o.a.OwnerAID, founder, o.pairOf(t, deviceC, 1), at),
	} {
		if _, _, err := o.m.recordAcceptance(founderTok, o.a.OwnerAID, pub, next,
			CeremonyExtras{NextPostQuantumDigest: pq, Binding: &st.anOwnersBinding}); err == nil {
			t.Errorf("a statement %s was accepted", name)
		}
	}
	honest := aRevealingOwnersStatement(t, o.a.OwnerAID, founder, []string{nextDigest, pq}, at)
	if _, _, err := o.m.recordAcceptance(founderTok, o.a.OwnerAID, pub, next,
		CeremonyExtras{NextPostQuantumDigest: pq, Binding: &honest.anOwnersBinding}); err != nil {
		t.Fatalf("the founding owner's own statement was refused: %v", err)
	}
	o.personAccepts(t, deviceC, cTok)
	o.m.completeCeremonyIfReady(o.ceremony(t))
	_, terms := o.terms(t, cTok)
	owners, _ := terms["owners"].([]any)
	served := ""
	for _, x := range owners {
		if m, _ := x.(map[string]any); m["aid"] == o.a.OwnerAID {
			b, _ := m["binding"].(map[string]any)
			served, _ = b["statement"].(string)
		}
	}
	if served != honest.Statement {
		t.Errorf("the terms serve %q as the founding owner's statement, want the one they handed in", served)
	}
}

// theRotationStandsWithTheMachineAndTheFounder fails unless raw, signed only
// by the machine's key in force and by the founder's key of generation g at
// the place the event before committed to it, extends the organisation's log
// as keri-go's validator, in this core's witness service, and keripy judge it.
func (o *anOrganisation) theRotationStandsWithTheMachineAndTheFounder(t *testing.T, raw []byte, g uint32) {
	t.Helper()
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	var machine ed25519.PrivateKey
	for i := 0; i < 8 && machine == nil; i++ {
		if k := o.theMachinesKeyAt(t, i); (aSigner{seed: k.Seed()}).key() == o.theMachinesKey(t) {
			machine = k
		}
	}
	if machine == nil {
		t.Fatal("the machine's key in force is not one its seed makes")
	}
	founder, founderPub, _, _ := o.theFoundersKeys(t, g)
	_, _, newest, err := theLogOf(o.m.kelToPresent(o.a.MachineAID))
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := keri.NextDigest(founderPub)
	ondex, index := slices.Index(newest.NextDigest, digest), slices.Index(ev.Keys, founderPub)
	if ondex < 0 || index < 0 || ev.Keys[0] != o.theMachinesKey(t) {
		t.Fatalf("the rotation does not list the machine first and the founder's revealed key (%d, %d)", index, ondex)
	}
	m, _ := keri.EncodeIndexedSignature(ed25519.Sign(machine, raw), keri.SignaturePlace{Index: 0, CurrentOnly: true})
	f, _ := keri.EncodeIndexedSignature(ed25519.Sign(founder, raw), keri.SignaturePlace{Index: index, Ondex: ondex})
	log := then(theLogServed(t, o.m.kelToPresent(o.a.MachineAID)), anEventOf(raw, m, f))
	keripyAlsoJudges(t, "a-revealed-owner", []aJudgedCase{anOrganisationsCase(t, "a-revealed-owner/machine-and-founder",
		"the machine and the founder alone give C's place to a pair C never bound", log, false)})
}
