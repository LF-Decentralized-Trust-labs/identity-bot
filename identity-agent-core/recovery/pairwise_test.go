package recovery

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// A recorded pairwise key the seed does not make is listed as not reproduced,
// with the contact, and does not refuse the archive.
func TestAPairwiseKeyTheSeedDoesNotMakeIsListedNotRefused(t *testing.T) {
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

	report, err := VerifyPairwiseContacts(seed, contacts)
	if err != nil || len(report.Checked) != 0 || len(report.NotReproduced) != 1 ||
		report.NotReproduced[0].ContactAID != contacts[0].AID {
		t.Fatalf("not listed as not reproduced: %+v %v", report, err)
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

	report, err := VerifyPairwiseContacts(seed, contacts)
	if err != nil {
		t.Fatal(err)
	}
	results := report.Checked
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
	report, err := VerifyPairwiseContacts(seed, contacts)
	if err != nil {
		t.Fatalf("a contact's own key was compared with this identity's pairwise key: %v", err)
	}
	if len(report.Checked) != 0 || len(report.NotChecked) != 1 || report.NotChecked[0].ContactAID != contacts[0].AID {
		t.Fatalf("%+v", report)
	}
}

// A contact the seed does not reproduce is said in the verify answer, and does
// not stop the identity being verified.
func TestVerifyListsAContactTheSeedDoesNotReproduce(t *testing.T) {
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
	got, err := svc.Verify(VerifyRequest{
		ArchiveB64: encodeB64(archive),
		Mnemonic:   testMnemonic,
	})
	if err != nil || len(got.PairwiseNotReproduced) != 1 || len(got.PairwiseChecks) != 0 {
		t.Fatalf("verify: %+v %v", got, err)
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
// another identifier, and the contact is listed as not reproduced.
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
	report, err := VerifyPairwiseContacts(seed, contact(4))
	if err != nil || len(report.Checked) != 1 || report.Checked[0].PairwiseAID != minted ||
		len(report.NotChecked)+len(report.NotReproduced) != 0 {
		t.Fatalf("a good contact: %+v %v", report, err)
	}
	report, err = VerifyPairwiseContacts(seed, contact(5))
	if err != nil || len(report.Checked) != 0 || len(report.NotReproduced) != 1 ||
		!strings.Contains(report.NotReproduced[0].Reason, "index 5") {
		t.Fatalf("a contact at the wrong index was not listed: %+v %v", report, err)
	}
}

// The identity's own key in force is what refuses a restore: an archive whose
// root seed and words make neither it is refused, whatever its contacts.
func TestAnArchiveWhoseSeedDoesNotMakeItsOwnKeyIsRefused(t *testing.T) {
	seed, _ := backup.MnemonicToBIP39Seed(testMnemonic, "")
	child, _ := backup.DerivePairwiseSeed(seed, 0, 0)
	own := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey))
	payload := func(key string) *RestoredPayload {
		return &RestoredPayload{
			Identity:  &store.IdentityState{AID: "EAid", PublicKey: key},
			KelEvents: []store.EventRecord{{AID: "EAid", RawBytesB64: "eyJ9"}},
			wordsSeed: seed,
		}
	}
	// Stands for the signer's derivation, which lives with the signer.
	keyFrom := func(id *store.IdentityState, seed []byte) error {
		child, _ := backup.DerivePairwiseSeed(seed, id.DerivationIndex, id.KeyGeneration)
		if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(child).Public().(ed25519.PublicKey)) != id.PublicKey {
			return errors.New("elsewhere")
		}
		return nil
	}
	if err := VerifyOwnKeyLog(payload(own), keyFrom); err != nil {
		t.Fatalf("the identity's own key was refused: %v", err)
	}
	var wrong *ErrOwnKeyNotReproduced
	if err := VerifyOwnKeyLog(payload("DAnotThisIdentitysKeyAAAAAAAAAAAAAAAAAAAAAAA"), keyFrom); !errors.As(err, &wrong) {
		t.Fatalf("a key the seed does not make was not refused: %v", err)
	}
}
