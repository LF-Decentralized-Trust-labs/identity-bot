package drivers

import (
	"identity-agent-core/iacrypto"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// witness returns a non-transferable witness identifier and a signer for it.
func witness(t *testing.T) (aid string, sign func(said string) string) {
	t.Helper()
	s, err := keri.GenerateSigner(false) // non-transferable
	if err != nil {
		t.Fatal(err)
	}
	aid, err = s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	return aid, func(said string) string {
		raw, err := s.Sign([]byte(said))
		if err != nil {
			t.Fatal(err)
		}
		qb64, err := keri.MatterQB64(keri.CodeEd25519Sig, raw)
		if err != nil {
			t.Fatal(err)
		}
		return qb64
	}
}

// A witness identifier IS its verifying key, so a receipt is checkable with
// nothing fetched.
func TestARealReceiptVerifiesWithNoLookup(t *testing.T) {
	aid, sign := witness(t)
	said := "EAAAsomeeventidentifier0123456789ABCDEFGHIJK"

	if err := VerifyReceipt(aid, said, sign(said)); err != nil {
		t.Fatalf("a genuine receipt did not verify: %v", err)
	}
}

// A receipt covers exactly the event it was issued for. Without this a receipt
// could be lifted off one event and presented as corroborating another.
func TestAReceiptDoesNotCoverAnEventItWasNotIssuedFor(t *testing.T) {
	aid, sign := witness(t)
	sig := sign("EAAAtheeventitwasissuedfor0123456789ABCDEFG")

	if err := VerifyReceipt(aid, "EBBBsomeotherentirelydifferentevent01234567", sig); err == nil {
		t.Fatal("a receipt for one event was accepted as covering another")
	}
}

// A receipt naming a witness that did not sign it proves nothing.
func TestAReceiptAttributedToTheWrongWitnessIsRefused(t *testing.T) {
	_, sign := witness(t)
	other, _ := witness(t)
	said := "EAAAsomeeventidentifier0123456789ABCDEFGHIJK"

	if err := VerifyReceipt(other, said, sign(said)); err == nil {
		t.Fatal("a receipt was accepted as coming from a witness that did not sign it")
	}
}

// A transferable identifier cannot be a witness here: checking its receipts
// would mean resolving its key log and deciding which key was in force, which
// is exactly what a receipt is supposed to avoid needing.
func TestATransferableWitnessIsRefused(t *testing.T) {
	s, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := s.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	said := "EAAAsomeeventidentifier0123456789ABCDEFGHIJK"
	raw, err := s.Sign([]byte(said))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := keri.MatterQB64(keri.CodeEd25519Sig, raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(aid, said, sig); err == nil {
		t.Fatal("a transferable identifier was accepted as a witness")
	}
}

// witnessedLog builds a log whose inception designates two witnesses with a
// threshold of two, and returns receipts from both.
func witnessedLog(t *testing.T) (in ValidateKELInput, w1, w2 string, sign1, sign2 func(string) string) {
	t.Helper()
	w1, sign1 = witness(t)
	w2, sign2 = witness(t)

	a, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	b, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	pubA, err := a.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	pubB, err := b.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	next, err := keri.NextDigest(pubB)
	if err != nil {
		t.Fatal(err)
	}
	toad := 2
	icp, err := keri.BuildInception(keri.InceptionInput{
		Keys: []string{pubA}, NextDigests: []string{next},
		Witnesses: []string{w1, w2}, Toad: &toad, Derivation: "self-addressing",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.ParseEvent(icp)
	if err != nil {
		t.Fatal(err)
	}
	sigRaw, err := a.Sign(icp)
	if err != nil {
		t.Fatal(err)
	}
	ctrlSig, err := keri.MatterQB64(keri.CodeEd25519Sig, sigRaw)
	if err != nil {
		t.Fatal(err)
	}

	in = ValidateKELInput{
		AID: ev.Identifier, RawEvents: [][]byte{icp}, Signatures: OneSignatureEach([]string{ctrlSig}),
		Receipts: map[string][]WitnessReceipt{
			ev.SAID: {
				{WitnessAID: w1, CesrSignature: sign1(ev.SAID)},
				{WitnessAID: w2, CesrSignature: sign2(ev.SAID)},
			},
		},
	}
	return in, w1, w2, sign1, sign2
}

// A log its designated witnesses have receipted reaches its threshold.
func TestAWitnessedLogReportsItsThresholdMet(t *testing.T) {
	in, _, _, _, _ := witnessedLog(t)
	got, err := ValidateKELFromBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if !got.KelVerified {
		t.Fatalf("the log did not verify: %v", got.ValidationErrors)
	}
	if !got.Witnessed {
		t.Fatalf("a fully receipted log was not reported as witnessed: %+v", got.WitnessDetail)
	}
	if len(got.WitnessDetail) != 1 || got.WitnessDetail[0].ReceiptsVerified != 2 {
		t.Fatalf("expected two verified receipts, got %+v", got.WitnessDetail)
	}
}

// Corroboration is separate from soundness. A log with no receipts is still a
// valid log; what it lacks is anybody else having seen it.
func TestAnUnwitnessedLogIsStillValidButNotWitnessed(t *testing.T) {
	in, _, _, _, _ := witnessedLog(t)
	in.Receipts = nil

	got, err := ValidateKELFromBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if !got.KelVerified {
		t.Fatal("a sound log was reported invalid because nobody had witnessed it")
	}
	if got.Witnessed {
		t.Fatal("a log with no receipts was reported as witnessed")
	}
}

// A threshold that undesignated witnesses could help meet is not a threshold:
// anybody can generate a key and sign.
func TestAReceiptFromAnUndesignatedWitnessDoesNotCount(t *testing.T) {
	in, w1, _, sign1, _ := witnessedLog(t)
	stranger, strangerSign := witness(t)

	for k := range in.Receipts {
		in.Receipts[k] = []WitnessReceipt{
			{WitnessAID: w1, CesrSignature: sign1(k)},
			{WitnessAID: stranger, CesrSignature: strangerSign(k)},
		}
	}

	got, err := ValidateKELFromBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Witnessed {
		t.Fatal("an outsider's receipt helped meet the threshold")
	}
	if got.WitnessDetail[0].ReceiptsVerified != 1 {
		t.Fatalf("expected only the designated witness to count, got %+v", got.WitnessDetail)
	}
}

// One witness must not meet a threshold of two by sending its receipt twice.
func TestOneWitnessCannotMeetAThresholdTwice(t *testing.T) {
	in, w1, _, sign1, _ := witnessedLog(t)
	for k := range in.Receipts {
		in.Receipts[k] = []WitnessReceipt{
			{WitnessAID: w1, CesrSignature: sign1(k)},
			{WitnessAID: w1, CesrSignature: sign1(k)},
		}
	}

	got, err := ValidateKELFromBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if got.Witnessed || got.WitnessDetail[0].ReceiptsVerified != 1 {
		t.Fatalf("one witness counted twice towards a threshold: %+v", got.WitnessDetail)
	}
}

// Each receipt with the shape of a genuine one is a signature check, and a served
// record can carry about a megabyte of them, each naming a designated witness.
// The allowance is per source and witness: a source that buries a genuine
// receipt behind more than the allowance loses it, and nothing another source
// holds is affected.
func TestTheReceiptChecksOfOneSourceAreBoundedAndOnlyItsOwn(t *testing.T) {
	// A well formed signature that fails, at the witness's own place (index 0).
	forged := func(n int, source int, aid string) []WitnessReceipt {
		var out []WitnessReceipt
		for i := 0; i < n; i++ {
			raw := make([]byte, 64)
			raw[0], raw[1], raw[2] = byte(i), byte(i>>8), 7
			sig, err := iacrypto.MatterIndexedSigQB64("A", 0, raw, 88)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, WitnessReceipt{WitnessAID: aid, CesrSignature: sig, Source: source})
		}
		return out
	}
	verified := func(t *testing.T, in ValidateKELInput) int {
		got, err := ValidateKELFromBytes(in)
		if err != nil {
			t.Fatal(err)
		}
		return got.WitnessDetail[0].ReceiptsVerified
	}
	// One source: its own genuine receipt, behind its own junk.
	for _, tc := range []struct{ junk, counted int }{{maxReceiptChecksPerWitness - 1, 1}, {maxReceiptChecksPerWitness, 0}, {20000, 0}} {
		in, w1, _, sign1, _ := witnessedLog(t)
		for k := range in.Receipts {
			in.Receipts[k] = append(forged(tc.junk, 1, w1), WitnessReceipt{WitnessAID: w1, CesrSignature: sign1(k), Source: 1})
		}
		if n := verified(t, in); n != tc.counted {
			t.Errorf("%d forged receipts of one source before its genuine one: %d counted, want %d", tc.junk, n, tc.counted)
		}
	}
	// Another source's junk, however much, spends none of this source's allowance.
	in, w1, _, sign1, _ := witnessedLog(t)
	for k := range in.Receipts {
		in.Receipts[k] = append(forged(20000, 1, w1), WitnessReceipt{WitnessAID: w1, CesrSignature: sign1(k), Source: 2})
	}
	if n := verified(t, in); n != 1 {
		t.Errorf("a hostile source's junk kept another source's genuine receipt from counting: %d", n)
	}
	// What has not the shape of a receipt costs nothing, and uses up nothing: not
	// text, not a signature indexed at another witness's place.
	in, w1, _, sign1, _ = witnessedLog(t)
	for k := range in.Receipts {
		var junk []WitnessReceipt
		for i := 0; i < 50; i++ {
			junk = append(junk, WitnessReceipt{WitnessAID: w1, CesrSignature: "junk", Source: 1})
		}
		other := forged(50, 1, w1)
		for i := range other {
			raw := make([]byte, 64)
			other[i].CesrSignature, _ = iacrypto.MatterIndexedSigQB64("A", 1, raw, 88) // w2's place, not w1's
		}
		in.Receipts[k] = append(append(junk, other...), WitnessReceipt{WitnessAID: w1, CesrSignature: sign1(k), Source: 1})
	}
	if n := verified(t, in); n != 1 {
		t.Errorf("receipts that are not worth a check used up the allowance: %d counted", n)
	}
}
