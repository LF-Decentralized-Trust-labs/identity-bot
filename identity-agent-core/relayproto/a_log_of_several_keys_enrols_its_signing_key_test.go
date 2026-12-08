package relayproto

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// aLogOfTwoKeys is a signed inception of two keys under the signing threshold
// kt, signed by the first key alone, as a CESR stream.
func aLogOfTwoKeys(t *testing.T, kt string) (string, string, []byte) {
	t.Helper()
	a, _ := keri.GenerateSigner(true)
	b, _ := keri.GenerateSigner(true)
	na, _ := keri.GenerateSigner(true)
	nb, _ := keri.GenerateSigner(true)
	pa, _ := a.PublicKey()
	pb, _ := b.PublicKey()
	npa, _ := na.PublicKey()
	npb, _ := nb.PublicKey()
	da, _ := keri.NextDigest(npa)
	db, _ := keri.NextDigest(npb)
	ev, err := keri.BuildInception(keri.InceptionInput{Keys: []string{pa, pb}, NextDigests: []string{da, db},
		Isith: json.RawMessage(kt), Nsith: json.RawMessage(`["1","1"]`), Derivation: "self-addressing"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := keri.ParseEvent(ev)
	signed, err := keri.SignEvent(ev, a)
	if err != nil {
		t.Fatal(err)
	}
	kel, err := keri.ExportKEL([][]byte{signed.Message})
	if err != nil {
		t.Fatal(err)
	}
	return parsed.Identifier, pa, kel
}

// An organisation's log lists its machine's key and its owner's, and only the
// machine's carries weight (kt ["1","0"]). Its signing key is the machine's,
// as for every other reader of the identity's key, so a service enrols it with
// that key. Fails with CurrentKey refusing every log of more than one key.
func TestALogOfSeveralKeysEnrolsTheOneKeyThatSignsForIt(t *testing.T) {
	aid, machine, kel := aLogOfTwoKeys(t, `["1","0"]`)
	got, err := CurrentKey(aid, kel)
	if err != nil {
		t.Fatalf("an organisation's log was not enrolled: %v", err)
	}
	raw, _ := keri.MatterRaw(keri.CodeEd25519, machine, ed25519.PublicKeySize)
	if !got.Equal(ed25519.PublicKey(raw)) {
		t.Fatal("the key enrolled is not the one whose signature alone meets the threshold")
	}
}

// Where either key alone meets the threshold, neither speaks for the
// identity, so the log is refused and the reason given.
func TestALogWhereEitherKeyAloneSignsIsRefused(t *testing.T) {
	aid, _, kel := aLogOfTwoKeys(t, `"1"`)
	if _, err := CurrentKey(aid, kel); err == nil || !strings.Contains(err.Error(), "each meet the signing threshold") {
		t.Fatalf("a log where either key signs alone was enrolled as one of them: %v", err)
	}
}
