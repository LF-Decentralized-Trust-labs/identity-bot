package store

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/devicekind"
	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof/foundingprooftest"
)

// An establishment event that names owners lists the machine's key first and
// each owner's key after it. Only the machine's key signs for the identity
// (drivers.SigningKeyOfRaw), so a save that names an owner's key, which the
// event lists, as the key in force is refused, and one naming the machine's
// key is taken. Fails with signsFor's check switched off: the owner's key is
// then recorded as the identity's.
func TestAListedKeyThatDoesNotSignIsNotRecordedAsTheKeyInForce(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 64)
	_, st := openStore(t)
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, false)
	if err := st.SaveRestoredIdentity(eventsOf(l), IdentityState{AID: l.AID, EventCount: 1},
		proofOf(t, devicekind.Machine, seed, l)); err != nil {
		t.Fatal(err)
	}
	ownerChain := foundingprooftest.Of(bytes.Repeat([]byte{3}, 64))
	owner := foundingprooftest.Founded(ownerChain, false)
	// The owners' shape: the machine's key alone meets the signing
	// threshold, and the owner's key is listed with no weight.
	k1, _ := chain.Key(1)
	icp, err := keri.ParseEvent(l.Raw(0))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := keri.BuildRotation(keri.RotationInput{Prefix: l.AID, Keys: []string{chain.Public(1), ownerChain.Public(0)},
		PriorSAID: icp.SAID, SN: 1, NextDigests: []string{ownerChain.Commitment(1)},
		Isith: json.RawMessage(`["1","0"]`), Nsith: json.RawMessage(`"1"`), Data: []json.RawMessage{foundingprooftest.OwnerSeal(owner)}})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(k1), raw), keri.SignaturePlace{Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	if signer := drivers.SigningKeyOfRaw(raw); signer != chain.Public(1) {
		t.Fatalf("the rotation's signing key is %q, want the machine's %q", signer, chain.Public(1))
	}
	if err := st.SaveEvent(EventRecord{AID: l.AID, SequenceNumber: 1, EventType: "rot", EventJSON: string(raw),
		RawBytesB64: base64.StdEncoding.EncodeToString(raw), Signatures: []string{sig}, CesrSignature: sig,
		Timestamp: "2026-12-07T00:00:00Z"}); err != nil {
		t.Fatal(err)
	}
	held, _ := st.GetIdentity()

	listed := *held
	listed.PublicKey, listed.KeyGeneration, listed.EventCount = ownerChain.Public(0), 1, 2
	if err := st.SaveIdentity(listed); !errors.Is(err, ErrRecordDoesNotFollowItsKeyLog) {
		t.Fatalf("a save recorded an owner's key, listed and not signing, as the key in force: %v", err)
	}
	if now, _ := st.GetIdentity(); now.PublicKey != held.PublicKey {
		t.Fatalf("a refused save changed the record's key to %q", now.PublicKey)
	}
	machine := *held
	machine.PublicKey, machine.KeyGeneration, machine.EventCount = chain.Public(1), 1, 2
	if err := st.SaveIdentity(machine); err != nil {
		t.Fatalf("the machine's key, the one that signs, was not recorded: %v", err)
	}
}
