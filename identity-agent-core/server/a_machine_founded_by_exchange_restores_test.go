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

	"github.com/go-chi/chi/v5"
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
	ownerSeed, err := owner.ownerIdentitySigningSeed(x)
	if err != nil {
		t.Fatal(err)
	}
	return m, wit, ownerSeed
}

// aFreshMachineKeepingThePool is aFreshMachine that finds witnesses in the
// list this test gave, kept for it whatever starting the core does.
func aFreshMachineKeepingThePool(t *testing.T) *CoreServer {
	t.Helper()
	pool := witness.BootstrapPool()
	s := aFreshMachine(t)
	usesTheBootstrapPool(t, func() []witness.BootstrapWitness { return pool })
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
	// The machine commits to no next key of its own: the newest event's next
	// keys are its owner's pair (ADR-087 Amendment 6, rule 9).
	next, _ := iacrypto.NextKeyDigest(keyAt(salted, id.KeyGeneration+1))
	if last := events[len(events)-1]; slices.Contains(nextDigestsOf(t, last), next) || len(nextDigestsOf(t, last)) != 2 {
		t.Fatalf("the newest event commits to a next key of the machine's, or not to one owner's pair: %+v", last)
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
// its owner's approval through the real routes, and is the same Identity
// Agent there: the same identifier, signing with the keys its seed
// derives through the salt, its recovery rotation made with them and held by
// its witness, its owner seal intact and its owner's request accepted, its
// contact and credential back. Its next archive restores too.
func TestAMachineFoundedByExchangeIsRestoredOnAFreshMachine(t *testing.T) {
	var owner *CoreServer
	m, wit, ownerSeed := aMachineFoundedByExchangeWithItsOwner(t, &owner)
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
	aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored).restoredByItsOwner(t)
	if got := restored.thisIdentityAgentsIdentifier(); got != aid {
		t.Fatalf("restored as %q, want %q", got, aid)
	}
	was, _ := machine.DataStore.GetIdentity()
	now, _ := restored.DataStore.GetIdentity()
	// The index comes back with the identity. The salt is the restored
	// machine's own from its recovery rotation on, so the machine it
	// replaces does not make its key.
	if now.DerivationIndex != was.DerivationIndex {
		t.Fatal("the index did not come back with the identity")
	}
	if len(now.FoundingSalt) != len(was.FoundingSalt) || bytes.Equal(now.FoundingSalt, was.FoundingSalt) {
		t.Fatal("the restored machine's key does not come through a salt of its own")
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
	aRestoreByApproval(t, restored, nil, owner, ownerSeed, second, again).restoredByItsOwner(t)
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
	var owner *CoreServer
	m, wit, ownerSeed := aMachineFoundedByExchangeWithItsOwner(t, &owner)
	machine := m.CoreServer
	aid := machine.thisIdentityAgentsIdentifier()
	archive := aScheduledArchive(t, machine, ownerSeed)
	theOwnerRotatesTheMachine(t, m, owner)
	signsThroughItsSalt(t, machine)
	afterAPass(t, "the witness holds the rotation made after the backup", func() bool {
		machine.witnessOwnLog()
		return len(wit.holds(t, aid)) == 2
	})

	restored := aFreshMachineKeepingThePool(t)
	aRestoreByApproval(t, machine, m, owner, ownerSeed, archive, restored).restoredByItsOwner(t)
	rotatedOnceByTheRestore(t, machine, restored)
	signsThroughItsSalt(t, restored)
	if held := wit.holds(t, aid); len(held) != 3 {
		t.Fatalf("the witness holds %d events, want the inception and two rotations", len(held))
	}
}

// theOwnerRotatesTheMachine has the founding owner, on their own device
// owner, rotate the identity of m, founded with them, through the owners'
// ceremony: a new machine key, signed by itself, and the owner's next pair
// (ADR-087 Amendment 6, rule 9). The machine never rotates alone.
func theOwnerRotatesTheMachine(t *testing.T, m *foundingMachine, owner *CoreServer) {
	t.Helper()
	anOrganisationOf(t, m, owner).aRoutineRotation(t, mustOwnerAID(t, m, owner))
}

// mustOwnerAID is the identifier owner is an owner of m's identity as.
func mustOwnerAID(t *testing.T, m *foundingMachine, owner *CoreServer) string {
	t.Helper()
	x, err := owner.ownerIdentityOf(m.thisIdentityAgentsIdentifier())
	if err != nil {
		t.Fatal(err)
	}
	return x.AID
}

// anOrganisationOf is m, founded with its founding owner's device owner, with
// the routes an owner's device reaches a ceremony through. The founding
// owner's next generation is read from the log.
func anOrganisationOf(t *testing.T, m *foundingMachine, owner *CoreServer) *anOrganisation {
	t.Helper()
	if err := m.initAssetHandler(); err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	r.Get("/api/signer/invites/{token}/ceremony-event", m.handleCeremonyEvent)
	r.Post("/api/signer/invites/{token}/ceremony-signature", m.handleCeremonySignature)
	r.Get("/api/signer/invites/{token}/ceremony-terms", m.handleCeremonyTerms)
	aid := m.thisIdentityAgentsIdentifier()
	ownerAID := mustOwnerAID(t, m, owner)
	o := &anOrganisation{m: m, owner: owner, a: store.FoundingAttempt{MachineAID: aid, OwnerAID: ownerAID},
		r: r, founderNext: 1, people: map[string][]aSigner{}, next: map[string]int{}, ids: map[string]aPairwiseIdentity{}}
	root, err := storedRootSeed(owner.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(root)
	events, _, _, err := theLogOf(m.kelToPresent(aid))
	if err != nil {
		t.Fatal(err)
	}
	g, err := ownerGenerationIn(root, ownerAID, events)
	if err != nil {
		t.Fatal(err)
	}
	o.founderNext = g
	return o
}
