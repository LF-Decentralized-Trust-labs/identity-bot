package recovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	keri "github.com/grapeid/keri-go"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/foundingproof/foundingprooftest"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/keyderivation"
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
			AID:       "Econtact00000000000000000000000000001",
			KeyScheme: 1, KeyBytes: bytes.Repeat([]byte{1}, 32),
			Status: "accepted",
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
	drawn := bytes.Repeat([]byte{3}, 32)
	pub, aid := contactIdentifierOf(t, seed, drawn)
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:       "Econtact00000000000000000000000000001",
			KeyScheme: 1, KeyBytes: drawn,
			Status: "accepted",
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
			AID:       "Econtact00000000000000000000000000001",
			PublicKey: "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w=",
			KeyScheme: 1, KeyBytes: bytes.Repeat([]byte{1}, 32),
			Status: "accepted",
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

	svc := aServiceOnAPersonsDevice(t.TempDir(), nil, nil)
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

// contactIdentifierOf is the key and identifier of the pairwise identity the
// root makes with a contact from drawn (purpose 1), as a contact's is minted.
func contactIdentifierOf(t *testing.T, root, drawn []byte) (ed25519.PublicKey, string) {
	t.Helper()
	k0, err := keyderivation.Ed25519Key(root, keyderivation.Contact, 0, drawn, 0)
	if err != nil {
		t.Fatal(err)
	}
	k1, _ := keyderivation.Ed25519Key(root, keyderivation.Contact, 0, drawn, 1)
	pq1, err := keyderivation.DerivePostQuantumKey(root, keyderivation.Contact, 0, drawn, 1)
	if err != nil {
		t.Fatal(err)
	}
	pub := k0.Public().(ed25519.PublicKey)
	built, err := iacrypto.BuildEd25519Inception(pub, k1.Public().(ed25519.PublicKey), pq1.Digest)
	if err != nil {
		t.Fatal(err)
	}
	return pub, built.AID
}

// A contact's pairwise identity is minted from the keys the root seed and the
// contact's 32 bytes make, so the seed and the bytes the archive records make
// that identifier again, and the check passes. With other bytes they make
// another identifier, and the contact is listed as not reproduced. A contact
// whose identifier is of any other key scheme is listed too, and never
// derived.
func TestTheRootSeedMakesEachPairwiseIdentityAgain(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	mine := bytes.Repeat([]byte{4}, 32)
	_, minted := contactIdentifierOf(t, seed, mine)
	contact := func(scheme int, drawn []byte) []ContactPairwiseExpectation {
		return []ContactPairwiseExpectation{{ContactRecord: store.ContactRecord{
			AID: "Econtact00000000000000000000000000001", RelationshipAID: minted, KeyScheme: scheme, KeyBytes: drawn,
		}}}
	}
	report, err := VerifyPairwiseContacts(seed, contact(1, mine))
	if err != nil || len(report.Checked) != 1 || report.Checked[0].PairwiseAID != minted ||
		len(report.NotChecked)+len(report.NotReproduced) != 0 {
		t.Fatalf("a good contact: %+v %v", report, err)
	}
	report, err = VerifyPairwiseContacts(seed, contact(1, bytes.Repeat([]byte{5}, 32)))
	if err != nil || len(report.Checked) != 0 || len(report.NotReproduced) != 1 ||
		!strings.Contains(report.NotReproduced[0].Reason, "do not belong together") {
		t.Fatalf("a contact with other bytes was not listed: %+v %v", report, err)
	}
	report, err = VerifyPairwiseContacts(seed, contact(0, nil))
	if err != nil || len(report.Checked) != 0 || len(report.NotReproduced) != 1 ||
		!strings.Contains(report.NotReproduced[0].Reason, "key scheme 0") {
		t.Fatalf("a contact of another key scheme was not listed: %+v %v", report, err)
	}
}

// aSignedLogAsStored is l as the store keeps a key log.
func aSignedLogAsStored(l *foundingprooftest.Log) []store.EventRecord {
	out := make([]store.EventRecord, 0, len(l.Events))
	for i, ev := range l.Events {
		rec := store.EventRecord{AID: l.AID, SequenceNumber: i, RawBytesB64: ev.RawB64, Signatures: ev.Sigs,
			CesrSignature: ev.Sigs[0], EventJSON: string(l.Raw(i))}
		if parsed, err := keri.ParseEvent(l.Raw(i)); err == nil {
			rec.EventType = parsed.Ilk
			if len(parsed.Keys) > 0 {
				rec.PublicKey = parsed.Keys[0]
			}
			if len(parsed.NextDigest) > 0 {
				rec.NextKeyDigest = parsed.NextDigest[0]
			}
		}
		out = append(out, rec)
	}
	return out
}

// ADR-029 Amendment 10, decision 3, for a restore, before anything is written: an archive is restored
// only where its root seed makes its identity's key, by the one check a first
// identity record is written behind, and nothing about the archive lets the
// check be passed over. Each case that could be taken for "nothing to check"
// is a refusal: no published key, no key log, a log kept without its signed
// bytes, and an archive that names no identity while its database holds one.
func TestAnArchiveWhoseSeedDoesNotMakeItsOwnKeyIsRefused(t *testing.T) {
	seed, _ := backup.MnemonicToBIP39Seed(testMnemonic, "")
	chain := foundingprooftest.Of(seed)
	l := foundingprooftest.Founded(chain, true)
	payload := func(change func(*RestoredPayload)) *RestoredPayload {
		p := &RestoredPayload{
			Identity:  &store.IdentityState{AID: l.AID, PublicKey: chain.Public(0)},
			KelEvents: aSignedLogAsStored(l),
			wordsSeed: seed,
			Bundle:    &backup.PayloadBundle{Sections: map[string][]byte{"root_seed": seed}},
		}
		if change != nil {
			change(p)
		}
		return p
	}
	if err := VerifyOwnKeyLog(payload(nil), devicekind.PersonsDevice, l.AID); err != nil {
		t.Fatalf("the identity's own key was refused: %v", err)
	}
	if err := VerifyOwnKeyLog(payload(func(p *RestoredPayload) { p.signedBy = chain.Public(0) }), devicekind.PersonsDevice, l.AID); err != nil {
		t.Fatalf("an archive signed by the key its seed makes was refused: %v", err)
	}
	otherSeed := bytes.Repeat([]byte{3}, 64)
	refusals := map[string]struct {
		kind     devicekind.Kind
		database string
		change   func(*RestoredPayload)
	}{
		"the words make another seed than the key's": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) {
			p.wordsSeed = otherSeed
			p.Bundle.Sections["root_seed"] = otherSeed
		}},
		"on a person's device the archive's seed is not the words'": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) {
			p.wordsSeed = otherSeed // the archive's seed still makes the key; the words do not make that seed
		}},
		// What somebody holding one of the identity's keys, and not its seed,
		// can write: the words open it, and the seed they make makes the key.
		"on a person's device the archive carries no root seed": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) {
			delete(p.Bundle.Sections, "root_seed")
		}},
		// The archive's signature checked under a key the seed does not make.
		"the key that signed is not the key the seed makes": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) {
			p.signedBy = chain.Public(1)
		}},
		"no published key": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) { p.Identity.PublicKey = "" }},
		"no key log":       {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) { p.KelEvents = nil }},
		"a log kept without its signed bytes": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) {
			p.KelEvents[0].RawBytesB64 = ""
		}},
		"no identity named while the database holds one": {devicekind.PersonsDevice, l.AID, func(p *RestoredPayload) { p.Identity = nil }},
		"the database holds another identity":            {devicekind.PersonsDevice, "EAnotherIdentityInTheDatabase", nil},
		"a front end only":                               {devicekind.FrontEndOnly, l.AID, nil},
		"no declared kind":                               {devicekind.Undeclared, l.AID, nil},
	}
	for name, c := range refusals {
		var wrong *ErrOwnKeyNotReproduced
		err := VerifyOwnKeyLog(payload(c.change), c.kind, c.database)
		if !errors.As(err, &wrong) || !errors.Is(err, foundingproof.ErrSeedDoesNotMakeThisKey) ||
			RefusalCode(err) != CodeSeedDoesNotMakeThisKey {
			t.Errorf("%s: want the refusal %q, got %v", name, CodeSeedDoesNotMakeThisKey, err)
		}
	}
	// An archive that names no identity and whose database holds none has
	// nothing to restore an identity from, and nothing to refuse.
	if err := VerifyOwnKeyLog(payload(func(p *RestoredPayload) { p.Identity = nil }), devicekind.PersonsDevice, ""); err != nil {
		t.Fatalf("an archive with no identity anywhere: %v", err)
	}
}

// An archive of an identity whose keys were handed to its owners passes the
// early check only on a machine, with the evidence of a restore an owner of
// it approved, and never on a person's device. A test of the check: no
// restore gives that evidence for such an identity today
// (foundingproof.HandOver).
func TestAHandedOverIdentitysArchiveIsHeldToWhatItsLogProves(t *testing.T) {
	o := foundingprooftest.AnOrganisationHandedOverThenChangedTwice()
	l := o.Log
	payload := func(root []byte, handOver *foundingproof.HandOver) *RestoredPayload {
		return &RestoredPayload{
			Identity:  &store.IdentityState{AID: l.AID, PublicKey: o.BKeys.Public(1), HandedOver: true, KeyGeneration: 1},
			KelEvents: aSignedLogAsStored(l),
			wordsSeed: bytes.Repeat([]byte{9}, 64), // an owner's words, which make no seed of this machine's
			Bundle:    &backup.PayloadBundle{Sections: map[string][]byte{"root_seed": root}},
			handOver:  handOver,
		}
	}
	approved := o.ApprovedBy(o.B, l)
	if err := VerifyOwnKeyLog(payload(o.Seed, approved), devicekind.Machine, l.AID); err != nil {
		t.Fatalf("a handed-over identity whose log proves it, approved by an owner now, was refused on a machine: %v", err)
	}
	// Outside a restore an owner approved, the same archive is refused.
	if err := VerifyOwnKeyLog(payload(o.Seed, nil), devicekind.Machine, l.AID); !errors.Is(err, foundingproof.ErrHandOverNotBorneOut) {
		t.Fatalf("a handed-over identity was restored with no approved restore: %v", err)
	}
	if err := VerifyOwnKeyLog(payload(o.Seed, approved), devicekind.PersonsDevice, l.AID); RefusalCode(err) != CodeSeedDoesNotMakeThisKey {
		t.Fatalf("a handed-over identity was not refused on a person's device: %v", err)
	}
	// The flag alone proves nothing: with a seed that made no key of the log
	// the archive is refused, whatever flag it carries.
	if err := VerifyOwnKeyLog(payload(bytes.Repeat([]byte{5}, 64), approved), devicekind.Machine, l.AID); RefusalCode(err) != CodeSeedDoesNotMakeThisKey {
		t.Fatalf("an archive marked handed over, with a seed that made none of its keys, was not refused: %v", err)
	}
}
