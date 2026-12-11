package recovery

import (
	"encoding/json"
	"strings"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/store"
	"identity-agent-core/store/storetest"
)

const (
	ownerMnemonic    = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	strangerMnemonic = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote"
)

// sealedTestMachineSeed is the own root seed of the machine that writes the
// sealed archives of these tests.
var sealedTestMachineSeed = func() []byte {
	seed := make([]byte, 64)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	return seed
}()

// sealedTestAID is the identifier of the identity those archives hold: the
// one founded with the keys sealedTestMachineSeed derives.
var sealedTestAID = foundingprooftest.Founded(foundingprooftest.Of(sealedTestMachineSeed), false).AID

// aMachineOfItsOwn is a machine whose own root seed is machineSeed, with the
// identity founded with the keys that seed derives recorded in its store,
// and what an archive of it carries: the identity's state and key log, and
// the extra sections given.
func aMachineOfItsOwn(t *testing.T, machineSeed []byte, extra ...backup.PayloadSection) (*store.SQLiteStore, *storetest.Founded, *backup.PayloadBundle) {
	t.Helper()
	st, err := store.NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	founded, err := storetest.Found(st, devicekind.Machine, machineSeed)
	if err != nil {
		t.Fatal(err)
	}
	state, err := st.GetIdentity()
	if err != nil || state == nil {
		t.Fatalf("the identity founded was not read back: %v", err)
	}
	identity, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	events, err := json.Marshal(storetest.EventsOf(founded.Log))
	if err != nil {
		t.Fatal(err)
	}
	bundle := &backup.PayloadBundle{Sections: map[string][]byte{}}
	for _, sec := range append([]backup.PayloadSection{
		{Name: "identity_state", Data: identity},
		{Name: backup.KeyLogSection, Data: events},
	}, extra...) {
		bundle.Ordered = append(bundle.Ordered, sec)
		bundle.Sections[sec.Name] = sec.Data
	}
	return st, founded, bundle
}

// aMachinesSignedArchive is an archive written by a machine whose own root
// seed is machineSeed: of the identity founded with the keys that seed
// derives, sealed to pubs, and signed by that identity as every archive is.
// It carries the identity's state and key log, and the extra sections given.
func aMachinesSignedArchive(t *testing.T, machineSeed []byte, extra []backup.PayloadSection, pubs, ownerBytes [][]byte) []byte {
	t.Helper()
	st, founded, bundle := aMachineOfItsOwn(t, machineSeed, extra...)
	result, err := (&backup.Collector{Store: st}).CreateArchive(
		backup.CollectOptions{Tiers: []string{backup.TierCritical}},
		backup.ExportRequest{
			Bundle:           bundle,
			SealToPublicKeys: pubs,
			SealToOwnerBytes: ownerBytes,
			ArchiveSigner:    signerIn(st, founded, 0),
		},
	)
	if err != nil {
		t.Fatalf("sealed export: %v", err)
	}
	return result.Bytes
}

// sealedArchiveFor builds an archive the way an Identity Agent that has never
// held its owner's seed would build one: a random backup key sealed to a
// public key, and no seed slot at all. The machine signs it as its identity,
// with the key its own root seed derives.
func sealedArchiveFor(t *testing.T, mnemonics ...string) []byte {
	t.Helper()

	var pubs [][]byte
	for _, m := range mnemonics {
		seed, err := backup.MnemonicToBIP39Seed(m, "")
		if err != nil {
			t.Fatal(err)
		}
		pub, err := backup.DeriveSealPublicKey(seed)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, pub)
	}
	return aMachinesSignedArchive(t, sealedTestMachineSeed, nil, pubs, nil)
}

// The whole round trip, end to end: an agent with no seed writes the archive,
// and the words alone bring the identity back. Nothing else is supplied —
// no sealing key, no passphrase, no knowledge that sealing was used at all.
func TestRestoreSealedArchiveFromThePhraseAlone(t *testing.T) {
	archive := sealedArchiveFor(t, ownerMnemonic)

	payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: ownerMnemonic})
	if err != nil {
		t.Fatalf("restore from the phrase alone: %v", err)
	}
	if payload.Identity == nil {
		t.Fatal("no identity came back from the archive")
	}
	if payload.Identity.AID != sealedTestAID {
		t.Fatalf("wrong identity restored: %s", payload.Identity.AID)
	}
}

// A phrase of any length but 24 is refused before any key is tried, among
// them twelve words whose checksum matches, by the code of words that are not
// a recovery phrase.
func TestRestoreSealedArchiveRefusesAPhraseThatIsNotTwentyFourWords(t *testing.T) {
	const twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	archive := sealedArchiveFor(t, testMnemonic)

	if _, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: testMnemonic}); err != nil {
		t.Fatalf("restore from its own words: %v", err)
	}
	if _, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: twelve}); RefusalCode(err) != CodeNotARecoveryPhrase {
		t.Fatalf("twelve words with a matching checksum: %v", err)
	}
	for _, n := range []int{11, 12, 13, 15, 18, 21, 25} {
		bad := strings.TrimSpace(strings.Repeat("abandon ", n))
		if _, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: bad}); err == nil {
			t.Fatalf("a %d-word phrase restored the archive", n)
		}
	}
}

// Holding the archive must not be enough. This is the property that makes it
// safe to store backups somewhere the owner does not control.
func TestAStrangerCannotRestoreASealedArchive(t *testing.T) {
	archive := sealedArchiveFor(t, ownerMnemonic)

	if _, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: strangerMnemonic}); err == nil {
		t.Fatal("somebody else's phrase restored the archive")
	}
	if _, err := RestoreFromArchive(archive, OpenRequest{}); err == nil {
		t.Fatal("the archive was restored with no key at all")
	}
}

// An organisation's archive: two owners, either of whom can restore the
// company's data alone.
func TestEitherOwnerRestoresAnOrganisationArchive(t *testing.T) {
	owners := []string{ownerMnemonic, "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title"}
	archive := sealedArchiveFor(t, owners...)

	for i, m := range owners {
		payload, err := RestoreFromArchive(archive, OpenRequest{Mnemonic: m})
		if err != nil {
			t.Fatalf("owner %d could not restore alone: %v", i, err)
		}
		if payload.Identity == nil {
			t.Fatalf("owner %d restored an archive with no identity in it", i)
		}
	}
}
