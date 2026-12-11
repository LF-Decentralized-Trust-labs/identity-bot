package backup

import (
	"bytes"
	"testing"

	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof/foundingprooftest"
	"identity-agent-core/store"
	"identity-agent-core/store/storetest"
)

// thePersonsSeed is the root seed of the identity these tests found on a
// person's device: the seed the test's recovery words make.
func thePersonsSeed() []byte {
	seed, err := MnemonicToBIP39Seed(testMnemonic, "")
	if err != nil {
		panic(err)
	}
	return seed
}

// theMachinesSeed is the root seed of the identity these tests found on a
// machine with owners: the machine's own, which no owner holds.
func theMachinesSeed() []byte { return bytes.Repeat([]byte{9}, 64) }

// signingAs is the signer an Identity Agent's own server gives its backup
// service: it reads the key log from st and signs with the first key seed
// makes. Where st holds no identity it answers that it cannot sign.
func signingAs(st store.Store, seed []byte) ArchiveSigner {
	chain := foundingprooftest.Of(seed)
	return LogSigner{Store: st, OwnKey: func() ([]byte, error) {
		key, _ := chain.Key(0)
		return key, nil
	}}
}

// anIdentityFoundedFrom founds a real identity in st from seed, with a key
// log that verifies, on a device of kind.
func anIdentityFoundedFrom(t *testing.T, st store.Store, kind devicekind.Kind, seed []byte) *storetest.Founded {
	t.Helper()
	founded, err := storetest.Found(st, kind, seed)
	if err != nil {
		t.Fatal(err)
	}
	return founded
}

// aServiceOnAPersonsDevice is NewService as a person's device makes it, whose
// stored root seed makes its identity's key and is a 24-word phrase's: the
// device that writes a backup its recovery words open. It signs as the
// identity aFoundedIdentity founds in st, once that is founded. With no store
// it has nothing to sign with, and writes no backup.
func aServiceOnAPersonsDevice(dataDir string, st store.Store) *Service {
	svc := NewService(dataDir, st)
	svc.Kind = devicekind.PersonsDevice
	svc.TheSeedMakesTheIdentitysKey = func() bool { return true }
	svc.TheSeedIsATwentyFourWordPhrases = func() bool { return true }
	if st != nil {
		svc.ArchiveSigner = signingAs(st, thePersonsSeed())
	}
	return svc
}

// aFoundedPersonsDevice is a person's device with a store of its own and a
// real identity founded in it, whose service signs as that identity.
func aFoundedPersonsDevice(t *testing.T, dataDir string) (*Service, *store.SQLiteStore) {
	t.Helper()
	st, err := store.NewSQLiteStore(dataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	aFoundedIdentity(t, st)
	return aServiceOnAPersonsDevice(dataDir, st), st
}
