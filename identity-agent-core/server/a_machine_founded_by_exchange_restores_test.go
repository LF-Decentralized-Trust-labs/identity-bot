package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// aMachineFoundedByExchange is a machine founded through the real routes, by
// prepare, the owner identity's anchor and commit, naming one witness that
// holds its inception. The owner's device holds the seed of sealTestMnemonic,
// so the machine seals its backups to the key those words give. It returns the
// machine, the witness, and the seed the owner identity signs requests with.
func aMachineFoundedByExchange(t *testing.T) (*foundingMachine, *ownerLogWitness, []byte) {
	t.Helper()
	var owner *CoreServer
	return aMachineFoundedByExchangeWithItsOwner(t, &owner)
}

// aMachineFoundedByExchangeWithItsOwner is aMachineFoundedByExchange that
// also hands back the owner's device.
func aMachineFoundedByExchangeWithItsOwner(t *testing.T, ownerOut **CoreServer) (*foundingMachine, *ownerLogWitness, []byte) {
	t.Helper()
	aMachineThatMayFound(t)
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	wit := aBootstrapWitness(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	phraseSeed, err := backup.MnemonicToBIP39Seed(sealTestMnemonic, "")
	if err != nil {
		t.Fatal(err)
	}
	owner := adoptingOwnerFrom(t, phraseSeed)
	*ownerOut = owner
	rec, a := adoptWith(t, owner, map[string]interface{}{"box_url": m.srv.URL, "adoption_code": code})
	if a.State != store.AttemptFounded {
		t.Fatalf("the founding did not complete: %d %s", rec.Code, rec.Body.String())
	}
	afterAPass(t, "the witness holds the machine's inception", func() bool {
		m.witnessOwnLog()
		return len(wit.holds(t, a.MachineAID)) == 1
	})
	x, known, err := owner.DataStore.MachineOwnerIdentity(a.OwnerAID)
	if err != nil || !known {
		t.Fatalf("the device does not hold the owner identity: %v", err)
	}
	ownerSeed, err := owner.pairwiseSigningSeed(x.KeyIndex)
	if err != nil {
		t.Fatal(err)
	}
	return m, wit, ownerSeed
}

// aFreshMachineKeepingThePool is aFreshMachine that finds witnesses in the
// registry this test gave, which starting a core replaces with its own.
func aFreshMachineKeepingThePool(t *testing.T) *CoreServer {
	t.Helper()
	pool := witness.BootstrapPool()
	s := aFreshMachine(t)
	witness.BootstrapWitnesses = func() []witness.BootstrapWitness { return pool }
	return s
}

// signsThroughItsSalt fails unless s's identity keeps a founding salt and the
// key in force is the one its root seed derives through it, at its index and
// generation, and not the one the seed gives without the salt.
func signsThroughItsSalt(t *testing.T, s *CoreServer) {
	t.Helper()
	id, err := s.DataStore.GetIdentity()
	if err != nil || id == nil {
		t.Fatalf("no identity: %v", err)
	}
	if len(id.FoundingSalt) != backup.FoundingSaltSize || id.DerivationIndex <= 0 {
		t.Fatalf("the identity keeps no founding salt (%d bytes) or index (%d)", len(id.FoundingSalt), id.DerivationIndex)
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	keyAt := func(p backup.OwnKeyPath, gen int) string {
		seed, err := p.SigningSeed(root, gen)
		if err != nil {
			t.Fatal(err)
		}
		return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	}
	salted := backup.OwnKeyPath{Index: id.DerivationIndex, Salt: id.FoundingSalt}
	if got := keyAt(salted, id.KeyGeneration); got != id.PublicKey {
		t.Fatalf("the key in force %s is not the one the seed derives through the salt (%s)", id.PublicKey, got)
	}
	if keyAt(backup.OwnKeyPath{Index: id.DerivationIndex}, id.KeyGeneration) == id.PublicKey {
		t.Fatal("the key is the one the seed gives without the salt, so the test proves nothing")
	}
	events, _ := s.DataStore.GetEvents(id.AID)
	next, _ := iacrypto.NextKeyDigest(keyAt(salted, id.KeyGeneration+1))
	if last := events[len(events)-1]; !slices.Contains(nextDigestsOf(t, last), next) {
		t.Fatalf("the newest event does not commit to the next key the salt derives: %+v", last)
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		t.Fatalf("the Identity Agent cannot sign as its identity: %v", err)
	}
	if got := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)); got != id.PublicKey {
		t.Fatalf("it signs with %s, not the key in force %s", got, id.PublicKey)
	}
}

// nextDigestsOf is the next-key digests an event of the identity's own log
// commits to.
func nextDigestsOf(t *testing.T, ev store.EventRecord) []string {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(ev.RawBytesB64)
	parsed, err := keri.ParseEvent(raw)
	if err != nil {
		t.Fatalf("event %d does not parse: %v", ev.SequenceNumber, err)
	}
	return parsed.NextDigest
}

// A machine founded by an exchange, so that every key it holds is derived
// through a founding salt, is backed up, restored onto a fresh machine with
// its owner's words through the client's calls alone, and is the same
// Identity Agent there: the same identifier, signing with the keys its seed
// derives through the salt, its recovery rotation made with them and held by
// its witness, its owner seal intact and its owner's request accepted, its
// contact and credential back. Its next archive restores too.
func TestAMachineFoundedByExchangeIsRestoredOnAFreshMachine(t *testing.T) {
	m, wit, ownerSeed := aMachineFoundedByExchange(t)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	signsThroughItsSalt(t, machine)
	c := meetsAContact(t, machine)
	if err := machine.DataStore.SaveCredential(store.CredentialRecord{
		SAID: "ECREDENTIALKEPT", IssuerAID: "EISSUEROFTHECREDENTIAL", HolderAID: aid,
		Status: "issued", Format: "acdc", CredentialType: "membership",
	}); err != nil {
		t.Fatal(err)
	}
	archive := aScheduledArchive(t, machine, ownerSeed)

	restored := aFreshMachineKeepingThePool(t)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("the owner could not restore a machine founded by an exchange: %d %s", w.Code, w.Body)
	}
	if got := restored.thisIdentityAgentsIdentifier(); got != aid {
		t.Fatalf("restored as %q, want %q", got, aid)
	}
	was, _ := machine.DataStore.GetIdentity()
	now, _ := restored.DataStore.GetIdentity()
	if !bytes.Equal(now.FoundingSalt, was.FoundingSalt) || now.DerivationIndex != was.DerivationIndex {
		t.Fatal("the founding salt or index did not come back with the identity")
	}
	rotatedOnceByTheRestore(t, machine, restored)
	signsThroughItsSalt(t, restored)
	if held := wit.holds(t, aid); len(held) != 2 {
		t.Fatalf("the witness holds %d events, want the inception and the recovery rotation", len(held))
	}

	// The owner seal is intact and the owner's signed request is accepted.
	before, _ := machine.sealedOwnerAuthority()
	after, err := restored.sealedOwnerAuthority()
	if err != nil || after.AID != before.AID || after.PublicKey != before.PublicKey {
		t.Fatalf("the owner seal did not come back: %+v %v", after, err)
	}
	resetSeenSignatures(t)
	w := httptest.NewRecorder()
	restored.buildRouter().ServeHTTP(w, signedFor(t, aid, "GET", "/api/backup/status", "", ownerSeed, time.Now()))
	if w.Code != http.StatusOK {
		t.Fatalf("the owner's signed request was refused: %d %s", w.Code, w.Body)
	}
	if got, err := restored.DataStore.GetContact(c.AID); err != nil || got == nil || got.RelationshipAID != c.RelationshipAID {
		t.Fatalf("the contact did not come back: %+v %v", got, err)
	}
	if cred, err := restored.DataStore.GetCredential("ECREDENTIALKEPT"); err != nil || cred == nil {
		t.Fatalf("the credential did not come back: %v", err)
	}

	// Backed up again, and that archive restores.
	second := aScheduledArchive(t, restored, ownerSeed)
	again := aFreshMachineKeepingThePool(t)
	if w := restoreThrough(t, again, second, sealTestMnemonic, writerOf(t, restored)); w.Code != http.StatusOK {
		t.Fatalf("the restored machine's next archive did not restore: %d %s", w.Code, w.Body)
	}
	rotatedOnceByTheRestore(t, restored, again)
	signsThroughItsSalt(t, again)
	if held := wit.holds(t, aid); len(held) != 3 {
		t.Fatalf("the witness holds %d events after the second restore, want 3", len(held))
	}
}

// A machine founded by an exchange rotates after its last backup, and its
// witness holds the rotation. The restore takes that rotation from the witness,
// checks that its key is one the archive's seed derives, through the salt, and
// makes its recovery rotation from the witnessed tip.
func TestAMachineFoundedByExchangeThatRotatedAfterItsBackupIsRestored(t *testing.T) {
	m, wit, ownerSeed := aMachineFoundedByExchange(t)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	archive := aScheduledArchive(t, machine, ownerSeed)
	keys, err := machine.ownRotationKeys()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := machine.rotateCarryingTheCommitment(aid, keys.Current, keys.Next)
	if err != nil {
		t.Fatal(err)
	}
	if err := machine.recordOwnRotation(rotated); err != nil {
		t.Fatal(err)
	}
	signsThroughItsSalt(t, machine)
	afterAPass(t, "the witness holds the rotation made after the backup", func() bool {
		machine.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	restored := aFreshMachineKeepingThePool(t)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic, writerOf(t, machine)); w.Code != http.StatusOK {
		t.Fatalf("a machine that rotated after its backup could not be restored: %d %s", w.Code, w.Body)
	}
	rotatedOnceByTheRestore(t, machine, restored)
	signsThroughItsSalt(t, restored)
	if held := wit.holds(t, aid); len(held) != 3 {
		t.Fatalf("the witness holds %d events, want the inception and two rotations", len(held))
	}
}
