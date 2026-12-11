package recovery

import (
	"crypto/ed25519"
	"encoding/json"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/secureenclave"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/store"
)

const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

func TestRestoreWrongSeedFails(t *testing.T) {
	archive := buildTestArchive(t, testMnemonic, nil)

	_, err := RestoreFromArchive(archive, OpenRequest{
		Mnemonic: "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
	})
	if err == nil {
		t.Fatal("wrong seed must fail archive open")
	}
}

func TestRestoreValidSeedPassesIntegrity(t *testing.T) {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := DerivePairwiseAtIndex(seed, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	contacts := []ContactPairwiseExpectation{{
		ContactRecord: store.ContactRecord{
			AID:       "Econtact00000000000000000000000000001",
			Alias:     "Alice",
			PublicKey: NormalizePublicKeyB64(pub),
			Status:    "accepted",
		},
	}}
	archive := buildTestArchive(t, testMnemonic, contacts)

	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testMnemonic})
	if err != nil {
		t.Fatal(err)
	}
	if payload.Identity == nil || payload.Identity.AID != testRecoveryAID {
		t.Fatalf("identity aid mismatch: %+v", payload.Identity)
	}
	if len(payload.Contacts) != 1 {
		t.Fatalf("contacts len %d", len(payload.Contacts))
	}
}

// theTestChainOf is the line of keys the identity a test archive holds is
// founded with: the keys root derives, or, where root is nil, the keys the
// seed mnemonic produces derives, as a person's own identity is.
func theTestChainOf(t testing.TB, mnemonic string, root []byte) foundingprooftest.Chain {
	t.Helper()
	if root == nil {
		seed, err := backup.MnemonicToBIP39Seed(mnemonic, "")
		if err != nil {
			t.Fatal(err)
		}
		root = seed
	}
	return foundingprooftest.Of(root)
}

// theTestIdentityOf is the identity a test archive holds, founded with the
// keys of theTestChainOf.
func theTestIdentityOf(t testing.TB, mnemonic string, root []byte) *foundingprooftest.Log {
	t.Helper()
	return foundingprooftest.Founded(theTestChainOf(t, mnemonic, root), false)
}

// testRecoveryAID is the identifier of the identity a test archive made with
// testMnemonic holds.
var testRecoveryAID = func() string {
	seed, err := backup.MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		panic(err)
	}
	return foundingprooftest.Founded(foundingprooftest.Of(seed), false).AID
}()

// aServiceOnAPersonsDevice is NewService as a person's device makes it: the
// kind of device a recovery from recovery words is made on.
func aServiceOnAPersonsDevice(dataDir string, st store.Store, backupSvc *backup.Service) *Service {
	svc := NewService(dataDir, st, backupSvc)
	svc.Kind = devicekind.PersonsDevice
	return svc
}

// aServiceOnAMachine is NewService as a machine that waits to be owned makes
// it, once that machine has started and so made its own root seed: the kind
// of device an Identity Agent with owners is restored onto.
func aServiceOnAMachine(t testing.TB, dataDir string, st store.Store, backupSvc *backup.Service) *Service {
	t.Helper()
	if _, err := secureenclave.MakeThisMachinesOwnSeed(dataDir); err != nil {
		t.Fatal(err)
	}
	svc := NewService(dataDir, st, backupSvc)
	svc.Kind = devicekind.Machine
	return svc
}

func buildTestArchive(t *testing.T, mnemonic string, contacts []ContactPairwiseExpectation) []byte {
	t.Helper()
	return buildTestArchiveWith(t, mnemonic, contacts, nil)
}

// buildTestArchiveWith builds one carrying extra sections, so a test can put
// something in the archive that a recovering device would otherwise never see.
func buildTestArchiveWith(t *testing.T, mnemonic string,
	contacts []ContactPairwiseExpectation, extra map[string][]byte) []byte {
	t.Helper()

	// A real identity, founded with the keys the archive's root seed derives
	// (the one the test names, or the recovery words' own), with its founding
	// event as signed: an archive is restored only where its seed makes its
	// identity's key.
	founded := theTestIdentityOf(t, mnemonic, extra["root_seed"])
	identity := store.IdentityState{
		AID:           founded.AID,
		PublicKey:     aSignedLogAsStored(founded)[0].PublicKey,
		NextKeyDigest: "digest",
		Created:       "2026-01-01T00:00:00Z",
		EventCount:    1,
	}
	idJSON, _ := json.Marshal(identity)
	contactsJSON, _ := json.Marshal(contacts)
	eventsJSON, _ := json.Marshal(aSignedLogAsStored(founded))

	bundle := &backup.PayloadBundle{
		Ordered: []backup.PayloadSection{
			{Name: "identity_state", Data: idJSON},
			{Name: "contacts", Data: contactsJSON},
		},
		Sections: map[string][]byte{
			"identity_state": idJSON,
			"contacts":       contactsJSON,
		},
	}
	if _, given := extra["kel_events"]; !given {
		bundle.Sections["kel_events"] = eventsJSON
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: "kel_events", Data: eventsJSON})
	}
	// A person's device carries the root seed its words make in every
	// archive it writes (backup's collector); a test that gives its own
	// seed, or none, says so in extra.
	if _, given := extra["root_seed"]; !given {
		wordsSeed, err := backup.MnemonicToBIP39Seed(mnemonic, "")
		if err != nil {
			t.Fatal(err)
		}
		bundle.Sections["root_seed"] = wordsSeed
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: "root_seed", Data: wordsSeed})
	}
	for k, v := range extra {
		if v == nil {
			delete(bundle.Sections, k)
			continue
		}
		bundle.Sections[k] = v
		bundle.Ordered = append(bundle.Ordered, backup.PayloadSection{Name: k, Data: v})
	}

	plain, err := backup.SerializePayloadBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	bek, err := backup.NewBEK()
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, err := backup.EncryptPayload(bek, plain)
	if err != nil {
		t.Fatal(err)
	}

	seedKEK, err := backup.SeedKEKFromMnemonic(mnemonic)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, wrapNonce, err := backup.WrapBEK(seedKEK, bek)
	if err != nil {
		t.Fatal(err)
	}

	manifest := backup.NewManifest(founded.AID, []string{backup.TierCritical}, "full")
	manifest.PayloadNonceB64 = backup.EncodeB64(nonce)
	manifest.KeySlots = []backup.KeySlot{{
		Type: backup.SlotSeedHD, WrappedBEKB64: backup.EncodeB64(wrapped), NonceB64: backup.EncodeB64(wrapNonce),
	}}
	for _, sec := range bundle.Ordered {
		manifest.Sections = append(manifest.Sections, backup.SectionMeta{
			Name:             sec.Name,
			DigestBlake3QB64: backup.DigestSectionMust(sec.Data),
			SizePlaintext:    len(sec.Data),
		})
	}

	// Signed by its identity, the way a real archive is, at the last event
	// of the key log it carries. A hand-built archive that skips this is
	// refused by every restore, so leaving it out would mean every test here
	// exercised a shape no real archive has.
	arch := &backup.ArchiveFile{Manifest: manifest, Ciphertext: ct}
	if err := signHeader(arch, bek, founded, theTestChainOf(t, mnemonic, extra["root_seed"])); err != nil {
		t.Fatal(err)
	}

	raw, err := backup.EncodeArchive(arch)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPairwiseAIDFromPublicKey(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i)
	}
	pub := backup.PairwisePublicKey(seed)
	aid := PairwiseAIDFromPublicKey(pub)
	if len(aid) < 2 || aid[0] != 'E' {
		t.Fatalf("unexpected aid %q", aid)
	}
}
