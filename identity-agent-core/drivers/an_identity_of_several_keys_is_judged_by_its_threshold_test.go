package drivers

import (
	"encoding/json"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// An identity of several keys is judged by its signing threshold, as KERI
// judges it, and every signature an event carries is read. The one key that
// signs for the identity alone is reported when there is one (TheSigningKey),
// and a caller that needs one key is refused, with the reason, when there is
// none.

type keyPair struct {
	s   keri.Signer
	pub string
	dig string
}

func newKeyPair(t *testing.T) keyPair {
	t.Helper()
	s, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	d, err := keri.NextDigest(pub)
	if err != nil {
		t.Fatal(err)
	}
	return keyPair{s, pub, d}
}

func signAt(t *testing.T, k keyPair, raw []byte, at int) string {
	t.Helper()
	sig, err := k.s.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	qb, err := keri.EncodeIndexedSignature(sig, keri.SamePlace(at))
	if err != nil {
		t.Fatal(err)
	}
	return qb
}

// machineAndOwnerLog is an organisation's log in the shape where the owners
// name its keys: the machine's key and an owner's key, kt ["1","0"], and a
// rotation that both sign because its prior commitment, ["1/2","1/2"], needs
// both keys it committed to.
func machineAndOwnerLog(t *testing.T) (aid string, raws [][]byte, sigs [][]string, machine1 keyPair) {
	t.Helper()
	m0, o0, m1, o1, m2, o2 := newKeyPair(t), newKeyPair(t), newKeyPair(t), newKeyPair(t), newKeyPair(t), newKeyPair(t)
	icp, err := keri.BuildInception(keri.InceptionInput{
		Keys: []string{m0.pub, o0.pub}, Isith: []byte(`["1","0"]`),
		NextDigests: []string{m1.dig, o1.dig}, Nsith: []byte(`["1/2","1/2"]`),
		Derivation: "self-addressing",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(icp)
	if err != nil {
		t.Fatal(err)
	}
	rot, err := keri.BuildRotation(keri.RotationInput{
		Prefix: ev.Identifier, Keys: []string{m1.pub, o1.pub}, PriorSAID: ev.SAID, SN: 1,
		Isith: []byte(`["1","0"]`), NextDigests: []string{m2.dig, o2.dig}, Nsith: []byte(`["1","1"]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev.Identifier, [][]byte{icp, rot}, [][]string{
		{signAt(t, m0, icp, 0), signAt(t, o0, icp, 1)},
		{signAt(t, m1, rot, 0), signAt(t, o1, rot, 1)},
	}, m1
}

func TestAMachineAndOwnerLogIsVerifiedAndTheMachineSignsForIt(t *testing.T) {
	aid, raws, sigs, machine := machineAndOwnerLog(t)
	got, err := ValidateKELFromBytes(ValidateKELInput{AID: aid, RawEvents: raws, Signatures: sigs})
	if err != nil {
		t.Fatal(err)
	}
	if !got.KelVerified {
		t.Fatalf("a correctly signed two-key log was refused: %v", got.ValidationErrors)
	}
	if got.CurrentPublicKey != machine.pub {
		t.Fatalf("the key that signs for the identity is %q, want the machine's %q", got.CurrentPublicKey, machine.pub)
	}
	if key, err := got.SigningKey(); err != nil || key != machine.pub {
		t.Fatalf("SigningKey = %q, %v; want the machine's key", key, err)
	}
	if len(got.CurrentKeys) != 2 || string(got.SigningThreshold) != `["1","0"]` {
		t.Fatalf("the key state is %v at %s, want both keys at [\"1\",\"0\"]", got.CurrentKeys, got.SigningThreshold)
	}
}

// The rotation's prior commitment is ["1/2","1/2"], so the machine's signature
// alone does not authorise it: the owner's is read and needed.
func TestARotationTheOwnerDidNotSignIsRefused(t *testing.T) {
	aid, raws, sigs, _ := machineAndOwnerLog(t)
	sigs[1] = sigs[1][:1]
	got, err := ValidateKELFromBytes(ValidateKELInput{AID: aid, RawEvents: raws, Signatures: sigs})
	if err != nil {
		t.Fatal(err)
	}
	if got.KelVerified || got.LogSound {
		t.Fatal("a rotation signed by the machine alone verified, against a prior commitment of both keys")
	}
}

// The owner's key carries no signing weight, so a log whose events the owner
// alone signed does not verify.
func TestTheOwnerAloneDoesNotSignForTheOrganisation(t *testing.T) {
	aid, raws, sigs, _ := machineAndOwnerLog(t)
	got, err := ValidateKELFromBytes(ValidateKELInput{
		AID: aid, RawEvents: raws[:1], Signatures: [][]string{sigs[0][1:]},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.KelVerified {
		t.Fatal("the owner's signature alone verified an inception where the owner's key has no weight")
	}
}

func severalKeysAt(t *testing.T, kt string, signers int) (ValidateKELInput, []keyPair) {
	t.Helper()
	a, b, n := newKeyPair(t), newKeyPair(t), newKeyPair(t)
	icp, err := keri.BuildInception(keri.InceptionInput{
		Keys: []string{a.pub, b.pub}, Isith: []byte(kt), NextDigests: []string{n.dig},
		Derivation: "self-addressing",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(icp)
	if err != nil {
		t.Fatal(err)
	}
	var sigs []string
	for i, k := range []keyPair{a, b}[:signers] {
		sigs = append(sigs, signAt(t, k, icp, i))
	}
	return ValidateKELInput{AID: ev.Identifier, RawEvents: [][]byte{icp}, Signatures: [][]string{sigs}}, []keyPair{a, b}
}

// A verified log of several keys with no one key that signs for it alone
// leaves the key empty, and a caller that needs one is told why.
func TestACallerThatNeedsOneKeyIsRefusedWhenNoOneKeySigns(t *testing.T) {
	for _, c := range []struct {
		kt      string
		signers int
		why     string
	}{
		{`"2"`, 2, "alone"},
		{`["1/2","1/2"]`, 2, "alone"},
		{`"1"`, 1, "each meet"},
		{`["1","1"]`, 1, "each meet"},
	} {
		in, _ := severalKeysAt(t, c.kt, c.signers)
		got, err := ValidateKELFromBytes(in)
		if err != nil {
			t.Fatal(err)
		}
		if !got.KelVerified {
			t.Fatalf("kt %s: a log signed to its threshold was refused: %v", c.kt, got.ValidationErrors)
		}
		if got.CurrentPublicKey != "" {
			t.Fatalf("kt %s: reported %q as the identity's one key", c.kt, got.CurrentPublicKey)
		}
		if _, err := got.SigningKey(); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Fatalf("kt %s: SigningKey error %v, want one saying %q", c.kt, err, c.why)
		}
	}
}

// A signature that names no key cannot be placed on an event two keys sign,
// so it is refused rather than read as the first key's.
func TestAnUnindexedSignatureOnATwoKeyEventIsRefused(t *testing.T) {
	in, keys := severalKeysAt(t, `["1","0"]`, 0)
	sig, err := keys[0].s.Sign(in.RawEvents[0])
	if err != nil {
		t.Fatal(err)
	}
	qb, err := keri.MatterQB64(keri.CodeEd25519Sig, sig)
	if err != nil {
		t.Fatal(err)
	}
	in.Signatures = [][]string{{qb}}
	got, err := ValidateKELFromBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.KelVerified || got.LogSound {
		t.Fatal("an unindexed signature was placed on an event two keys sign")
	}
}

func TestTheSigningKeyIsTheOneKeyTheThresholdNeedsAndTakes(t *testing.T) {
	keys := []string{"A", "B"}
	for _, c := range []struct {
		kt   string
		want string
	}{
		{`["1","0"]`, "A"},
		{`["0","1"]`, "B"},
		{`["1","1/2"]`, "A"},
		{`["1/2","1/2"]`, ""},
		{`["1","1"]`, ""},
		{`"1"`, ""},
		{`"2"`, ""},
	} {
		got, err := TheSigningKey(keys, json.RawMessage(c.kt))
		if got != c.want || (c.want == "" && err == nil) {
			t.Fatalf("kt %s: TheSigningKey = %q, %v; want %q", c.kt, got, err, c.want)
		}
	}
	if got, err := TheSigningKey([]string{"A"}, json.RawMessage(`"1"`)); got != "A" || err != nil {
		t.Fatalf("one key at \"1\": %q, %v", got, err)
	}
	// A machine and two owners whose keys carry no weight: the machine's key.
	three := []string{"M", "O1", "O2"}
	if got, err := TheSigningKey(three, json.RawMessage(`["1","0","0"]`)); got != "M" || err != nil {
		t.Fatalf("three keys at [\"1\",\"0\",\"0\"]: %q, %v; want M", got, err)
	}
	if got, err := TheSigningKey(three, json.RawMessage(`["1/2","1/2","1/2"]`)); got != "" || err == nil {
		t.Fatalf("three keys at halves: %q, %v; want none", got, err)
	}
}
