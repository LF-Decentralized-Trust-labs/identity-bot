package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	keri "github.com/grapeid/keri-go"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keriengine"
	"identity-agent-core/store"
)

// A hand-over is for good, and the witnessing pass's check does not mark an
// identity handed over as no longer listing this machine, whichever finishes
// first. The check reads the identity's record, then asks its witnesses, which
// takes a while; the owners' hand-over can finish in between, and its rotation,
// which the witnesses then hold, lists none of this machine's keys. The
// identity then says it was handed over, never that its owners named another
// machine.
func TestRule10AHandOverWhileTheWitnessesAreAskedIsNotMarked(t *testing.T) {
	o := aFoundedOrganisation(t)
	if !o.m.endBackground(backgroundStopWait) {
		t.Fatal("the machine's background work did not end")
	}
	id, _ := o.m.DataStore.GetIdentity()
	other := ed25519.NewKeyFromSeed([]byte("another machine's seed, 32 bytes"))
	away := o.theOwnersRotationNaming(t, iacrypto.VerkeyQB64(other.Public().(ed25519.PublicKey)), other, true)

	// The hand-over is kept while the witnesses are asked.
	o.m.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		if err := o.m.markHandedOver(id.AID); err != nil {
			t.Error(err)
		}
		return []map[string]interface{}{away}, nil
	}
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); stopped || err != nil {
		t.Errorf("the check stopped a machine whose identity was handed over: %v %v", stopped, err)
	}
	if held, _ := o.m.DataStore.GetIdentity(); !held.HandedOver || held.NoLongerListed != "" {
		t.Errorf("the record says handed_over %v, no_longer_listed %q", held.HandedOver, held.NoLongerListed)
	}
	if said := theIdentityAsSaid(t, o); said.NoLongerListed != "" {
		t.Errorf("the identity is said to be no longer listed: %+v", said)
	}
}

// And where the check marked the identity first, the hand-over that follows
// takes the mark away.
func TestRule10AHandOverAfterTheMarkTakesItAway(t *testing.T) {
	o := aFoundedOrganisation(t)
	if !o.m.endBackground(backgroundStopWait) {
		t.Fatal("the machine's background work did not end")
	}
	id, _ := o.m.DataStore.GetIdentity()
	other := ed25519.NewKeyFromSeed([]byte("another machine's seed, 32 bytes"))
	away := o.theOwnersRotationNaming(t, iacrypto.VerkeyQB64(other.Public().(ed25519.PublicKey)), other, true)
	o.m.witnessedBeyondFor = func(string, []store.EventRecord) ([]map[string]interface{}, error) {
		return []map[string]interface{}{away}, nil
	}
	if stopped, err := o.m.stopSigningWhereTheLogDoesNotListThisMachine(); !stopped || err != nil {
		t.Fatalf("the owners named another machine and this one did not stop: %v %v", stopped, err)
	}
	if err := o.m.markHandedOver(id.AID); err != nil {
		t.Fatal(err)
	}
	if held, _ := o.m.DataStore.GetIdentity(); !held.HandedOver || held.NoLongerListed != "" {
		t.Errorf("the record says handed_over %v, no_longer_listed %q", held.HandedOver, held.NoLongerListed)
	}
	if said := theIdentityAsSaid(t, o); said.NoLongerListed != "" {
		t.Errorf("the identity is said to be no longer listed: %+v", said)
	}
}

// theIdentityAsSaid is what the identity route says of the machine's identity.
func theIdentityAsSaid(t *testing.T, o *anOrganisation) IdentityResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	o.m.handleIdentity(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	var said IdentityResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &said); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return said
}

// theOwnersRotationNaming is the owners' rotation, after the newest event of
// the organisation's log, that names machineKey as the key that signs for
// it, signed by by and, where ownerSigns, by the owner, as the witnesses
// would hold it.
func (o *anOrganisation) theOwnersRotationNaming(t *testing.T, machineKey string, by ed25519.PrivateKey, ownerSigns bool) map[string]interface{} {
	t.Helper()
	id, _ := o.m.DataStore.GetIdentity()
	stored, _ := o.m.DataStore.GetEvents(id.AID)
	tip := stored[len(stored)-1]
	founderNext, founderKey, _, _ := o.theFoundersKeys(t, 1)
	ks := theOwnersKeyState{MachineKey: machineKey, Threshold: 1,
		Owners: []anOwnersPlace{{AID: o.a.OwnerAID, Key: founderKey, Next: o.founderPair(t, 2)}}}
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		t.Fatal(err)
	}
	p, err := o.m.KeriDriver.(eventCommitter).Prepare(keriengine.PrepareRequest{Name: id.AID, Ilk: "rot", Keys: keys, Kt: kt,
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
