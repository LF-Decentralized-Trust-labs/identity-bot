package server

import (
	"bytes"
	"identity-agent-core/devicekind"
	"identity-agent-core/secureenclave/seedwraptest"
	"os"
	"path/filepath"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/store"
)

// An identity founded by an exchange is found again only through its founding
// salt (ADR-087 Amendment 1 item 4): its signing key, its rotation keys and its
// post-quantum next keys all come through the salt, and none of them is the
// key the root seed alone gives at that place.
func TestAnIdentityFoundedByAnExchangeSignsThroughItsSalt(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	root, err := seedwraptest.AStartedMachinesSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x5a}, backup.FoundingSaltSize)
	path := backup.OwnKeyPath{Index: 3000001, Salt: salt}
	seed, _ := path.SigningSeed(root, 0)
	next, _ := path.SigningSeed(root, 1)
	key := verkeyOf(seed)
	nextKey := verkeyOf(next)
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{
		AID: "ESALTED", PublicKey: key, NextKeyDigest: iacrypto.Blake3QB64Must([]byte(nextKey)),
		DerivationIndex: 3000001, FoundingSalt: salt,
	}); err != nil {
		t.Fatal(err)
	}

	got, err := s.identitySigningSeed()
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the identity's signing key was not found through its salt: %v", err)
	}
	if _, gen, err := s.ownKeyAt(nextKey); err != nil || gen != 1 {
		t.Fatalf("the next key was not found as generation 1: %v %d", err, gen)
	}
	rk, err := s.ownRotationKeys()
	if err != nil || rk.Current != nextKey {
		t.Fatalf("the rotation does not reveal the salted next key: %v", err)
	}
	pqSeed, _ := path.PostQuantumSeed(root, 1)
	want, _ := iacrypto.PostQuantumNextKeyFromSeed(pqSeed)
	digests, _ := s.postQuantumPreRotationAt(s.ownKeyPath(), rk.Next, 1)
	if len(digests) != 2 || digests[1] != want.Digest {
		t.Fatalf("the post-quantum commitment was not derived through the salt: %v", digests)
	}

	// Without the salt the same place gives another key, and this
	// Identity Agent then holds no key for the identity.
	unsalted, _ := backup.DerivePairwiseSeed(root, 3000001, 0)
	if bytes.Equal(unsalted, seed) {
		t.Fatal("the salted key is the unsalted one")
	}
	id, _ := s.DataStore.GetIdentity()
	id.FoundingSalt = nil
	if _, err := identitySigningSeedFrom(id, root); err == nil {
		t.Fatal("the identity's key was found with its salt erased")
	}
}

// The salt is kept with the identity's state, so a backup of the store
// carries it and a restore finds the identity's keys again.
func TestARestoreBringsASaltedIdentitysKeysBack(t *testing.T) {
	s := agentWithDerivedIdentity(t)
	root, err := seedwraptest.AStartedMachinesSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{0x33}, backup.FoundingSaltSize)
	seed, _ := backup.OwnKeyPath{Index: 3000002, Salt: salt}.SigningSeed(root, 0)
	if err := store.RecordAFixtureIdentity(s.DataStore, store.IdentityState{
		AID: "ESALTED", PublicKey: verkeyOf(seed), DerivationIndex: 3000002, FoundingSalt: salt,
	}); err != nil {
		t.Fatal(err)
	}
	snap, err := backup.SnapshotSQLite(s.DataStore.(*store.SQLiteStore).DB(), s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "identity.db")
	if err := os.WriteFile(file, snap, 0o600); err != nil {
		t.Fatal(err)
	}

	// A fresh store on a machine with the same root seed.
	dir := t.TempDir()
	fresh, err := store.NewSQLiteStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fresh.Close() })
	if _, err := fresh.ImportSnapshotProving(file, store.SeedAndKind{Seed: root, Kind: devicekind.Machine}); err != nil {
		t.Fatal(err)
	}
	id, err := fresh.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("the restore brought no identity back: %v", err)
	}
	if !bytes.Equal(id.FoundingSalt, salt) {
		t.Fatal("the restore did not bring the founding salt back")
	}
	got, err := identitySigningSeedFrom(id, root)
	if err != nil || !bytes.Equal(got, seed) {
		t.Fatalf("the restored identity's key is not found again: %v", err)
	}
}
