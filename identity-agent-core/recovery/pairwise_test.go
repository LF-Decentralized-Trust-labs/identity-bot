package recovery

import (
	"encoding/base64"
	"errors"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

func TestPairwiseMismatchHardError(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:               "Econtact00000000000000000000000000001",
			RelationshipIndex: 1,
			Status:            "accepted",
		},
		PairwisePublicKey: "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=", // a real key, and not this contact's
	}}

	_, _, err = VerifyPairwiseContacts(seed, contacts)
	if err == nil {
		t.Fatal("expected pairwise mismatch hard error")
	}
	if _, ok := err.(*ErrPairwiseMismatch); !ok {
		t.Fatalf("expected ErrPairwiseMismatch, got %T: %v", err, err)
	}
}

func TestPairwiseMatchSucceeds(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, aid, err := DerivePairwiseAtIndex(seed, 3, 0)
	if err != nil {
		t.Fatal(err)
	}
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:               "Econtact00000000000000000000000000001",
			RelationshipIndex: 3,
			Status:            "accepted",
		},
		PairwisePublicKey: NormalizePublicKeyB64(pub),
	}}

	results, _, err := VerifyPairwiseContacts(seed, contacts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !results[0].Matched {
		t.Fatalf("unexpected results: %+v", results)
	}
	if results[0].PairwiseAID != aid {
		t.Fatalf("aid mismatch: %s vs %s", results[0].PairwiseAID, aid)
	}
}

// A contact's public_key is the contact's own key, from its key log, and no key
// this identity derives. It is not an expectation, so it neither refuses the
// archive (it did, for every archive that held a contact) nor counts as a
// check: a contact with no pairwise identity is reported as not checked.
func TestAContactsOwnKeyIsNotTakenForThisIdentitysPairwiseKey(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:               "Econtact00000000000000000000000000001",
			PublicKey:         "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=",
			RelationshipIndex: 1,
			Status:            "accepted",
		},
	}}
	checks, unchecked, err := VerifyPairwiseContacts(seed, contacts)
	if err != nil {
		t.Fatalf("a contact's own key was compared with this identity's pairwise key: %v", err)
	}
	if len(checks) != 0 || len(unchecked) != 1 || unchecked[0].ContactAID != contacts[0].AID {
		t.Fatalf("checked %+v, not checked %+v", checks, unchecked)
	}
}

func TestVerifyEndpointRejectsPairwiseMismatch(t *testing.T) {
	seed, _ := backup.MnemonicToBIP39Seed(testMnemonic, "")
	pub, _, _ := DerivePairwiseAtIndex(seed, 0, 0)
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:       "Econtact00000000000000000000000000001",
			PublicKey: NormalizePublicKeyB64(pub),
		},
		// Explicit wrong expectation must fail even if public_key matches.
		PairwisePublicKey: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
	}}
	archive := buildTestArchive(t, testMnemonic, contacts)

	svc := NewService(t.TempDir(), nil, nil)
	_, err := svc.Verify(VerifyRequest{
		ArchiveB64: encodeB64(archive),
		Mnemonic:   testMnemonic,
	})
	if err == nil {
		t.Fatal("verify must fail on pairwise mismatch")
	}
}

// A key compares equal to itself in every spelling, including one whose
// standard base64 begins with "B", which was stripped as if it were a code.
func TestAKeyStartingWithBComparesEqualToItself(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString("B/awzunMRvtYlgq21ZegG9MD5kNmLbPNspHGcryAbK4=")
	if err != nil {
		t.Fatal(err)
	}
	std := NormalizePublicKeyB64(raw)
	for _, other := range []string{std, base64.RawURLEncoding.EncodeToString(raw), iacrypto.VerkeyQB64(raw), iacrypto.NonTransferableAIDQB64(raw)} {
		if ok, _, _, err := PublicKeysEqual(std, other); err != nil || !ok {
			t.Fatalf("%s and %s did not compare equal (%v)", std, other, err)
		}
	}
}

// A contact's pairwise identity is minted from the keys the root seed derives
// at its relationship index, so the seed and the index the archive records
// make that identifier again, and the check passes. At another index they make
// another identifier, and the archive is refused before any wait begins.
func TestTheRootSeedMakesEachPairwiseIdentityAgain(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	minted, err := relationshipIdentifierAt(seed, 4)
	if err != nil {
		t.Fatal(err)
	}
	contact := func(index int) []ContactPairwiseExpectation {
		return []ContactPairwiseExpectation{{ContactRecord: store.ContactRecord{
			AID: "Econtact00000000000000000000000000001", RelationshipAID: minted, RelationshipIndex: index,
		}}}
	}
	checks, unchecked, err := VerifyPairwiseContacts(seed, contact(4))
	if err != nil || len(checks) != 1 || !checks[0].Matched || checks[0].PairwiseAID != minted || len(unchecked) != 0 {
		t.Fatalf("a good contact: %+v %+v %v", checks, unchecked, err)
	}
	_, _, err = VerifyPairwiseContacts(seed, contact(5))
	var wrong *ErrRelationshipNotReproduced
	if !errors.As(err, &wrong) || wrong.Index != 5 {
		t.Fatalf("a contact at the wrong index was not refused: %v", err)
	}
}
