package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/backup"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/store"
)

// What a request to prepare a founding must prove, each refusal through the
// real route, and nothing founded or prepared by a refused one.

// resigned has the claimer, and a founding owner where one is named, sign
// the request again after a test changed it, as an honest device would.
func (c aClaim) resigned(t *testing.T, owner *CoreServer) aClaim {
	t.Helper()
	text, err := prepareFoundingText(c.req, c.offer, prepareFoundingRole)
	if err != nil {
		t.Fatal(err)
	}
	if root, err := storedRootSeed(owner.DataDir); err == nil {
		if key, err := ownerKeyAt(root, c.attempt.OwnerAID, 0); err == nil &&
			iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)) == c.req.OwnerKey {
			keyText, _ := prepareFoundingText(c.req, c.offer, ownerKeyRole)
			c.req.OwnerKeySignature, _ = login.SignString(string(keyText), key.Seed())
		}
		clear(root)
	}
	c.req.OwnerSignature, _ = owner.signAsOwnerIdentity(c.attempt.ClaimerAID, text)
	if fo := c.req.FoundedOwner; fo != nil && fo.AID == c.attempt.OwnerAID {
		ownerText, _ := prepareFoundingText(c.req, c.offer, foundedOwnerRole)
		fo.Signature, _ = owner.signAsOwnerIdentity(fo.AID, ownerText)
	}
	return c
}

func refusedNothingPrepared(t *testing.T, m *foundingMachine, c aClaim, want int, says string) {
	t.Helper()
	status, _, body := c.prepare(t, m)
	if status != want || (says != "" && !strings.Contains(body, says)) {
		t.Fatalf("answered %d %s; wanted %d saying %q", status, body, want, says)
	}
	if ex, err := m.DataStore.LiveFoundingExchange(); err == nil && ex.State != store.ExchangeOffered {
		t.Fatalf("a refused request left the exchange %s", ex.State)
	}
}

func aClaimToRefuse(t *testing.T, separate bool) (*foundingMachine, *CoreServer, aClaim) {
	t.Helper()
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	return m, owner, claimFor(t, owner, m, code, separate)
}

func TestAClaimFromAnotherIdentityThanTheExpectedIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	other, _, _ := owner.mintAMachineOwnerIdentity("other", machineKindIndividual)
	c.req.OwnerAID = other
	refusedNothingPrepared(t, m, c, http.StatusForbidden, "Wrong owner")
}

func TestAClaimWithNoOwnerKeyIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	c.req.OwnerPublicKey = ""
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusBadRequest, "owner_public_key")
}

func TestAClaimWithAKeyItsLogDoesNotPutInForceIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	c.req.OwnerPublicKey = "not-a-key"
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusForbidden, "not the one its own log puts in force")
}

func TestAMachineNobodyToldCannotBeClaimed(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, "any", false)
	resetExpectedClaimForTest()
	refusedNothingPrepared(t, m, c, http.StatusConflict, "")
}

func TestAKeyLogThatProvesNothingIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	forged := make([]map[string]interface{}, len(c.req.OwnerKEL))
	for i, ev := range c.req.OwnerKEL {
		cp := map[string]interface{}{}
		for k, v := range ev {
			cp[k] = v
		}
		forged[i] = cp
	}
	forged[0]["cesr_signature"] = "AA" + strings.Repeat("A", 86)
	c.req.OwnerKEL = forged
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusForbidden, "")
}

func TestAMachineThatCannotCheckAKeyLogRefuses(t *testing.T) {
	m, _, c := aClaimToRefuse(t, false)
	engine := m.KeriDriver
	m.KeriDriver = nil
	defer func() { m.KeriDriver = engine }()
	refusedNothingPrepared(t, m, c, http.StatusForbidden, "cannot verify a key log")
}

func TestAFoundingOwnerNamedWithoutItsKeyIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, true)
	c.req.FoundedOwner.PublicKey = ""
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusForbidden, "")
}

func TestAClaimWithItsFoundingOwnerRemovedIsRefused(t *testing.T) {
	m, _, c := aClaimToRefuse(t, true)
	c.req.FoundedOwner = nil
	refusedNothingPrepared(t, m, c, http.StatusForbidden, "does not prove who is making it")
}

// The founding owner named is somebody else's identity. The claimer holds a
// key that identity once used, shows its log as it stood before the rotation
// that retired it, and signs with the old key. A witness the log designates
// holds the rotation, and that refuses it.
func TestAnOwnerProvedWithAKeyItsIdentityRetiredFoundsNothing(t *testing.T) {
	wit := newStandInWitness(t)
	m, owner, c := aClaimToRefuse(t, true)
	theirs := newRotatingControllerWitnessedBy(t, "held-by-someone-else", wit.key)
	wit.mu.Lock()
	wit.held[theirs.aid] = []map[string]interface{}{inceptionRecordOf(theirs), signedRotation(t, theirs)}
	wit.mu.Unlock()
	retired, _ := theirs.signers[0].PublicKey()
	c.req.FoundedOwner = &foundedOwner{AID: theirs.aid, PublicKey: retired,
		KEL: []map[string]interface{}{inceptionRecordOf(theirs)}}
	c.req.OwnerDID = nil
	c = c.resigned(t, owner)
	ownerText, _ := prepareFoundingText(c.req, c.offer, foundedOwnerRole)
	c.req.FoundedOwner.Signature = sign(t, theirs.signers[0], ownerText)
	refusedNothingPrepared(t, m, c, http.StatusForbidden, "not the whole history")
}

// A machine somebody else set up can always reach a witness, so a history
// nobody other than the presenter confirms is refused there.
func TestARentedMachineRefusesAHistoryNoWitnessConfirms(t *testing.T) {
	// The owner identity is made with a witness, as it must be, and then that
	// witness can no longer be reached, so nobody confirms its history.
	wit := aBootstrapWitness(t)
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, "provisioned", false)
	wit.goesDown()
	if !m.mustBeCorroborated() {
		t.Fatal("this machine is not one that refuses an unconfirmed history")
	}
	refusedNothingPrepared(t, m, c, http.StatusForbidden, "could confirm")
}

func TestWhoeverScansFirstLocksTheComputerToTheirIdentity(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	second := adoptingOwner(t)
	them, _, _ := second.mintAMachineOwnerIdentity("second", machineKindIndividual)
	if status, _ := post(t, m, "/api/provisioning/expect", mustJSON(t, map[string]string{
		"claim_token": c.req.AdoptionCode, "owner_aid": them})); status != http.StatusConflict {
		t.Fatalf("a second scan was told it may claim: %d", status)
	}
	if status, _, body := c.prepare(t, m); status != http.StatusOK {
		t.Fatalf("the first scanner's claim was refused: %d %s", status, body)
	}
	_ = owner
}

func TestAnOwnerIdentityThatAlreadyAnchorsOneIsRefused(t *testing.T) {
	m, owner, c := aClaimToRefuse(t, false)
	if _, err := owner.anchorInOwnerLog(c.attempt.OwnerAID, aMachine, 0, aMachine); err != nil {
		t.Fatal(err)
	}
	c.req.OwnerKEL = owner.kelToPresent(c.attempt.OwnerAID)
	refusedNothingPrepared(t, m, c.resigned(t, owner), http.StatusForbidden, "already owns something")
}

// After founding, every founding route is refused as already paired.
func TestAFoundedMachineIsNotFoundedAgain(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	owner := adoptingOwner(t)
	if rec, _ := adopt(t, owner, m.srv.URL, m.offeredFromItsScreen(t), ""); rec.Code != http.StatusOK {
		t.Fatal(rec.Body.String())
	}
	for _, path := range []string{"/api/pairing/begin", "/api/pairing/prepare"} {
		if status, body := post(t, m, path, []byte("{}")); status != http.StatusConflict || !strings.Contains(string(body), "Already paired") {
			t.Errorf("%s on a founded machine answered %d %s", path, status, body)
		}
	}
}

// Each machine gets its own owner identity, a computer in front of you is
// founded as a sealed one is (its own root, one owner seal, no delegator),
// the kind is recorded with the machine and with the owner identity's index,
// and a kind nobody recognises is refused.
func TestEachMachineIsFoundedAlikeWithItsOwnOwnerIdentityAndKind(t *testing.T) {
	aMachineThatMayFound(t)
	owner := adoptingOwner(t)
	var founded []store.FoundingAttempt
	for _, kind := range []string{machineKindIndividual, machineKindOrganisation} {
		m := aFoundingMachine(t)
		rec, a := adoptWith(t, owner, map[string]interface{}{"box_url": m.srv.URL,
			"adoption_code": m.offeredFromItsScreen(t), "accept_never_confirmed": true, "kind": kind})
		if rec.Code != http.StatusOK {
			t.Fatal(rec.Body.String())
		}
		founded = append(founded, a)
		events, _ := m.DataStore.GetEvents(a.MachineAID)
		ev, err := keri.ParseEvent([]byte(events[0].EventJSON))
		if err != nil || ev.Ilk != "icp" || ev.Delegator != "" {
			t.Fatalf("the %s machine did not found its own root: %v", kind, err)
		}
		var body struct {
			A []map[string]string `json:"a"`
		}
		_ = json.Unmarshal([]byte(events[0].EventJSON), &body)
		if len(body.A) != 1 || body.A[0]["i"] != a.OwnerAID {
			t.Fatalf("the %s machine's founding does not name exactly its owner: %v", kind, body.A)
		}
		x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID)
		if x.Kind != kind || x.KeyScheme != 1 || len(x.KeyBytes) != backup.OwnerBytesLen {
			t.Fatalf("the owner identity keeps kind %q, scheme %d and %d bytes, not %s from a draw", x.Kind, x.KeyScheme, len(x.KeyBytes), kind)
		}
	}
	if founded[0].OwnerAID == founded[1].OwnerAID {
		t.Fatal("two machines share an owner identity")
	}
	agents, _ := owner.DataStore.ListAdoptedAgents()
	kinds := map[string]string{}
	for _, a := range agents {
		kinds[a.SignsAsAID] = a.Kind
	}
	if kinds[founded[0].MachineAID] != machineKindIndividual || kinds[founded[1].MachineAID] != machineKindOrganisation {
		t.Fatalf("the machines are not recorded with their kinds: %v", kinds)
	}
	rec, _ := adoptWith(t, owner, map[string]interface{}{"box_url": "http://x", "adoption_code": "c", "kind": "spaceship"})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("an unrecognised kind was answered %d", rec.Code)
	}
}

// The commit records whom the machine seals its backups to, gives those keys
// a way back into its volume, and remembers its owner's keys.
func TestACommitRecordsTheSealKeysTheVolumeRecoveryAndThePeer(t *testing.T) {
	aMachineThatMayFound(t)
	m := aFoundingMachine(t)
	var recovery []string
	m.volumeRecovery = func(keys []string) error { recovery = keys; return nil }
	code := m.offeredFromItsScreen(t)
	owner := adoptingOwner(t)
	c := claimFor(t, owner, m, code, false)
	_, got, _ := c.prepare(t, m)
	if status, body := anchorAndCommit(t, owner, m, c, got); status != http.StatusOK {
		t.Fatal(body)
	}
	cfg, _ := m.backupService().LoadConfig()
	if len(cfg.SealToPublicKeysB64) == 0 || strings.Join(cfg.SealToPublicKeysB64, ",") != strings.Join(c.req.BackupSealPublicKeysB64, ",") {
		t.Fatalf("the seal keys recorded are %v", cfg.SealToPublicKeysB64)
	}
	// The owner bytes are kept beside their key, and given to the volume with it.
	if len(c.req.BackupSealOwnerBytesB64) != 1 || strings.Join(cfg.SealToOwnerBytesB64, ",") != strings.Join(c.req.BackupSealOwnerBytesB64, ",") {
		t.Fatalf("the owner bytes recorded are %v, sent %v", cfg.SealToOwnerBytesB64, c.req.BackupSealOwnerBytesB64)
	}
	var wantRecovery []string
	for i, k := range c.req.BackupSealPublicKeysB64 {
		wantRecovery = append(wantRecovery, k+":"+c.req.BackupSealOwnerBytesB64[i])
	}
	if strings.Join(recovery, ",") != strings.Join(wantRecovery, ",") {
		t.Fatalf("the volume recovery was given %v", recovery)
	}
	peers, err := m.loadPeers()
	if c.req.OwnerDID == nil {
		t.Fatal("the claim carried no owner keys, so the test proves nothing")
	}
	if _, ok := peers[c.req.OwnerDID.AID]; err != nil || !ok {
		t.Fatalf("the machine did not remember its owner's keys: %v", err)
	}
}
