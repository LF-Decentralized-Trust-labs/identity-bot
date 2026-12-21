package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/schemas"
	"identity-agent-core/secureenclave/seedwraptest"
	"identity-agent-core/store"
)

// The witnessed log is added to the log kept here in more ways than the check
// a machine's request makes: a restore installs it, a log somebody else
// rotated is taken up, and a machine its owners list again takes it in. Each
// leaves the log level with its witnesses, so a machine whose removal it
// anchors must be removed as it is added: nothing looks at those seals again.

const (
	aLaptop           = "ELaptopThatWasRemoved"
	theLaptopsGrant   = "ECredentialOfTheRemovedLaptop"
	theLaptopsRemoval = "ERevocationOfTheLaptopsGrant"
)

// listsTheLaptop puts the laptop's row and its grant, in force, where s keeps
// them.
func listsTheLaptop(t *testing.T, s *CoreServer) {
	t.Helper()
	grantOnRecord(t, s)
	if err := s.controllers().Put(ControllerGrant{ControllerAID: aLaptop, CredentialSAID: theLaptopsGrant}); err != nil {
		t.Fatal(err)
	}
}

func grantOnRecord(t *testing.T, s *CoreServer) {
	t.Helper()
	if err := s.DataStore.SaveCredential(store.CredentialRecord{SAID: theLaptopsGrant, IssuerAID: s.thisIdentityAgentsIdentifier(),
		HolderAID: aLaptop, SchemaSAID: schemas.ControllerGrant.Schema.SAID, AcdcJson: "{}", Status: "issued"}); err != nil {
		t.Fatal(err)
	}
}

// theRemoval is the seal that anchors the revocation of the laptop's grant.
func theRemoval() map[string]interface{} {
	return map[string]interface{}{"i": theLaptopsGrant, "s": "1", "d": theLaptopsRemoval}
}

// anchorsTheRemoval has s sign the interaction that anchors the removal.
func anchorsTheRemoval(t *testing.T, s *CoreServer) store.EventRecord {
	t.Helper()
	aid := s.thisIdentityAgentsIdentifier()
	got, err := s.KeriDriver.Interact(aid, []interface{}{theRemoval()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.saveOwnInteraction(aid, got.IxnEvent, got.RawBytesB64, got.SequenceNumber, ""); err != nil {
		t.Fatal(err)
	}
	events, _ := s.DataStore.GetEvents(aid)
	return events[len(events)-1]
}

func theLaptopIsRemoved(t *testing.T, s *CoreServer) {
	t.Helper()
	if rec, err := s.DataStore.GetCredential(theLaptopsGrant); err != nil || rec == nil || rec.Status != "revoked" {
		t.Errorf("the grant the log added revokes is recorded as %+v (%v)", rec, err)
	}
	if _, had, err := s.controllers().Get(aLaptop); had || err != nil {
		t.Errorf("the machine whose removal the log added anchors is still listed (%v)", err)
	}
}

func TestAMachineIsRemovedWhereItsRemovalIsInALogSomebodyElseRotated(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	second := w.aSecondCopy(t)
	listsTheLaptop(t, w.s)

	w.witnessTakes(t, second, w.rotates(t, second, ""))
	removal := anchorsTheRemoval(t, second)
	w.witnessTakes(t, second, removal)

	w.signs(t, w.s, "EAnchoredByTheFirstCopy")
	w.s.witnessOwnLog()
	afterAPass(t, "the rotated log is taken up", func() bool {
		kept := w.keptDigests(t, w.s)
		return len(kept) == 3 && kept[2] == digestOfKept(t, removal.RawBytesB64)
	})
	theLaptopIsRemoved(t, w.s)
}

func TestAGrantIsRevokedWhereItsRevocationIsInTheLogARestoreInstalls(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	bob := startPeer(t, "bob")
	person := aPersonWitnessedBy(t, bob)
	grantOnRecord(t, person)
	archive := aPersonsArchive(t, person)
	removal := anchorsTheRemoval(t, person)
	raw, _ := base64.StdEncoding.DecodeString(removal.RawBytesB64)
	if err := bob.takes(t, person.thisIdentityAgentsIdentifier(), raw, removal.CesrSignature); err != nil {
		t.Fatal(err)
	}

	restored := aFreshPersonsDevice(t)
	pointTheBootstrapPoolAt(t, bob.witnessKey, frontOf(t, bob).url)
	if w := restoreThrough(t, restored, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("not restored: %d %s", w.Code, w.Body)
	}
	if rec, err := restored.DataStore.GetCredential(theLaptopsGrant); err != nil || rec == nil || rec.Status != "revoked" {
		t.Fatalf("the grant the installed log revokes is recorded as %+v (%v)", rec, err)
	}
}

func TestAMachineIsRemovedWhereItsRemovalIsInTheLogThatListsThisMachineAgain(t *testing.T) {
	o := aFoundedOrganisation(t)
	m := o.m.CoreServer
	theWitnessesAreAsked(t, m, nil)
	listsTheLaptop(t, m)
	id, _ := m.DataStore.GetIdentity()
	before, _ := m.DataStore.GetEvents(id.AID)

	// The owners' rotation names this machine's next key, and that key signs
	// the interaction after it, which anchors the laptop's removal.
	root, _ := storedRootSeed(m.DataDir)
	next, _ := ownKeyPathOf(id).SigningSeed(root, 1)
	clear(root)
	key := ed25519.NewKeyFromSeed(next)
	rotation := o.theOwnersRotationNaming(t, verkeyOf(next), key, true)
	seal, _ := json.Marshal(theRemoval())
	raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: id.AID,
		PriorSAID: digestOfKept(t, rotation["raw_bytes_b64"].(string)), SN: len(before) + 1, Data: []json.RawMessage{seal}})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), keri.SignaturePlace{Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	beyond := []map[string]interface{}{rotation,
		{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw), "cesr_signatures": []string{sig}}}
	if _, err := verifiedAfter(id.AID, before, beyond); err != nil {
		t.Fatalf("the log this test makes does not verify: %v", err)
	}

	if err := m.signAgainAt(id, nil, beyond, verkeyOf(next), 1); err != nil {
		t.Fatal(err)
	}
	theLaptopIsRemoved(t, m)
}

// An event the log already holds removes nothing again: a machine removed and
// then asked for anew waits for its new grant, and the removal kept before
// says nothing about that one.
func TestARemovalAlreadyInTheLogDoesNotTakeAwayAMachineWaitingForANewGrant(t *testing.T) {
	w := aWitnessedOwnLog(t)
	w.witnessIsListed(t)
	listsTheLaptop(t, w.s)
	anchorsTheRemoval(t, w.s)
	second := w.aSecondCopy(t)
	more := w.signs(t, second, "EAnchoredSince")
	if err := w.s.DataStore.UpdateCredentialStatus(theLaptopsGrant, "revoked"); err != nil {
		t.Fatal(err)
	}
	if err := w.s.controllers().Put(ControllerGrant{ControllerAID: aLaptop, CredentialPending: true}); err != nil {
		t.Fatal(err)
	}
	w.s.witnessedBeyondFor = func(_ string, held []store.EventRecord) ([]map[string]interface{}, error) {
		events, err := second.DataStore.GetEvents(w.aid)
		return ownLogForVerification(events[len(held):]), err
	}
	id, _ := w.s.DataStore.GetIdentity()
	if err := w.s.takeUpTheRecoveredLog(id, false); err != nil {
		t.Fatal(err)
	}
	if kept := w.keptDigests(t, w.s); kept[len(kept)-1] != digestOfKept(t, more.RawBytesB64) {
		t.Fatal("the log was not taken up, so this proves nothing")
	}
	if _, had, _ := w.s.controllers().Get(aLaptop); !had {
		t.Fatal("a machine waiting for a new grant was taken away by the removal of its earlier one")
	}
}
