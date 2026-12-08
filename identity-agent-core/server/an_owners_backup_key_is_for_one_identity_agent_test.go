package server

import (
	"bytes"
	"net/http"
	"testing"

	"identity-agent-core/backup"
	"identity-agent-core/keyderivation"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// ownerFromThePhrase is an owner's device and the BIP39 seed its recovery
// phrase produces, which is its root seed. The seed is a fresh one for each
// test, so the owner identities it mints are too: stand-in witnesses outlive
// a test, and an identity minted twice from one seed would look extended
// elsewhere.
func ownerFromThePhrase(t *testing.T) (*CoreServer, []byte) {
	t.Helper()
	owner := adoptingOwner(t)
	seed, err := secureenclave.LoadRootSeed(owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return owner, seed
}

// foundedBy founds a fresh machine from owner's device through the real routes
// and returns it with the owner identity that owns it.
func foundedBy(t *testing.T, owner *CoreServer) (*foundingMachine, store.FoundingAttempt) {
	t.Helper()
	m := aFoundingMachine(t)
	return m, foundedFrom(t, owner, m)
}

// foundedFrom founds m from owner's device through the real routes: the one
// way a test founds a machine (ADR-087 Amendment 6, rule 11).
func foundedFrom(t *testing.T, owner *CoreServer, m *foundingMachine) store.FoundingAttempt {
	t.Helper()
	code := m.offeredFromItsScreen(t)
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if rec.Code != http.StatusOK || a.State != store.AttemptFounded {
		t.Fatalf("the founding did not complete: %d %s", rec.Code, rec.Body.String())
	}
	return a
}

// The key a machine records is the one for the owner identity its owner seal
// names, from the owner's seed and that identity's bytes: a different key for
// each machine one person owns, never the person's own. An archive of one
// machine does not open with the other's key, and the owner's words alone
// restore it on a store that has never seen either.
func TestEachMachineAPersonOwnsSealsToAKeyOfItsOwn(t *testing.T) {
	aMachineThatMayFound(t)
	owner, seed := ownerFromThePhrase(t)
	mA, aA := foundedBy(t, owner)
	mB, aB := foundedBy(t, owner)

	keyFor := func(m *foundingMachine, a store.FoundingAttempt) (priv, pub []byte) {
		t.Helper()
		cfg, err := m.backupService().LoadConfig()
		if err != nil || len(cfg.SealToPublicKeysB64) != 1 {
			t.Fatalf("the machine recorded %v (%v), want one owner key", cfg.SealToPublicKeysB64, err)
		}
		priv, pub, bytesOf := ownerKeyOf(t, owner, seed, a.OwnerAID)
		if cfg.SealToPublicKeysB64[0] != backup.EncodeB64(pub) {
			t.Fatal("the machine recorded a key that is not its owner identity's")
		}
		if len(cfg.SealToOwnerBytesB64) != 1 || cfg.SealToOwnerBytesB64[0] != backup.EncodeB64(bytesOf) {
			t.Fatalf("the machine recorded owner bytes %v, not its owner identity's", cfg.SealToOwnerBytesB64)
		}
		return priv, pub
	}
	privA, pubA := keyFor(mA, aA)
	_, pubB := keyFor(mB, aB)
	privB, _, _ := ownerKeyOf(t, owner, seed, aB.OwnerAID)
	if bytes.Equal(pubA, pubB) {
		t.Fatal("two machines one person owns seal to the same key")
	}
	if _, own, _ := backup.DeriveSealKeypair(seed); bytes.Equal(own, pubA) || bytes.Equal(own, pubB) {
		t.Fatal("a machine seals to its owner's own key")
	}
	if !owner.isOwnBackupSealKey(pubA, nil) {
		t.Fatal("the owner's device does not recognise an owner identity's key as one of its own")
	}

	res, err := mA.backupService().Export("", "", "", []string{backup.TierCritical})
	if err != nil {
		t.Fatalf("machine A could not back up: %v", err)
	}
	if _, _, err := backup.OpenArchive(res.Bytes, backup.OpenRequest{SealPrivateKey: privB}); err == nil {
		t.Fatal("machine B's key opened machine A's archive")
	}
	if _, _, err := backup.OpenArchive(res.Bytes, backup.OpenRequest{SealPrivateKey: privA}); err != nil {
		t.Fatalf("machine A's key does not open its archive: %v", err)
	}

	// Opened from the phrase's seed alone, as on a new device with nothing
	// else: no record of the owner identity, no store.
	got, err := recovery.RestoreFromArchive(res.Bytes, recovery.OpenRequest{
		BIP39Seed: seed, ExpectedWriterKey: writerOfMachine(t, mA)})
	if err != nil {
		t.Fatalf("the owner's phrase alone does not restore machine A's archive: %v", err)
	}
	if got.Manifest.IdentityAID != aA.MachineAID {
		t.Fatalf("the restore opened %s, want machine A %s", got.Manifest.IdentityAID, aA.MachineAID)
	}
}

// ownerKeyOf is the sealing key of the owner identity aid, made as the words
// alone make it: from the owner's seed and the identity's 32 bytes.
func ownerKeyOf(t *testing.T, owner *CoreServer, seed []byte, aid string) (priv, pub, ownerBytes []byte) {
	t.Helper()
	id, minted, err := owner.DataStore.MachineOwnerIdentity(aid)
	if err != nil || !minted || id.KeyScheme != 1 || len(id.KeyBytes) != backup.OwnerBytesLen {
		t.Fatalf("no owner identity made from a draw for %s: %+v %v", aid, id, err)
	}
	priv, pub, err = keyderivation.MachineOwnerSealKey(seed, id.KeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub, id.KeyBytes
}

func writerOfMachine(t *testing.T, m *foundingMachine) []byte {
	t.Helper()
	return writerOf(t, m.CoreServer)
}

// Agreeing to own an organisation hands it the key of the owner identity
// minted in the same step, which therefore exists before the key is derived.
func TestASignerHandsTheKeyOfTheIdentityItClaimsAMachineWith(t *testing.T) {
	owner, seed := ownerFromThePhrase(t)
	aid, _, err := owner.mintAnIdentityToClaimAMachineWith(machineKindOrganisation)
	if err != nil {
		t.Fatal(err)
	}
	keys, ownerBytes, err := owner.ownerBackupSealPublicKeys(aid)
	if err != nil {
		t.Fatal(err)
	}
	_, want, bytesOf := ownerKeyOf(t, owner, seed, aid)
	if keys[0] != backup.EncodeB64(want) || len(ownerBytes) != 1 || ownerBytes[0] != backup.EncodeB64(bytesOf) {
		t.Fatal("the key and bytes are not the owner identity's")
	}
}
