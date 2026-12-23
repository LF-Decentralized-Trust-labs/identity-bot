package server

// t = 11 -> give_backup_key. The owner's device's half of an owner giving the
// key that opens an organisation's backups
// (an_owner_gives_the_key_that_opens_the_backups.go is the organisation's).
//
// Scanning the code is the whole of what the person does: it is how the device
// learns the organisation's address. Nothing here is for them to decide, so no
// approval is asked for (GenericPreview.NoApproval): the device checks the
// organisation, and what it sends is a public key only this owner gains by.
//
// The device sends nothing until it has checked that the organisation signed
// the Ask with the key its witnessed log puts in force, that this log names,
// as an owner, an owner identity this device minted, and that this owner agreed
// to own it (thisOwnerAgreed): anybody can write a log that names an owner of
// another organisation, whose identifier and key are public. It says the key is
// recorded only on the organisation's signed receipt for this very statement.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/recovery"
	"identity-agent-core/secureenclave"
)

// Base-layer authenticated: the Ask carries sig and signer_oobi, and the
// reading below requires the signer to be the organisation it names.
func init() { registerAsk(ActionGiveBackupKey, giveBackupKeyAsk{}) }

type giveBackupKeyAsk struct{}

func (giveBackupKeyAsk) Action() string { return "give_backup_key" }

// What the person reads where the key was not recorded. Each says what to do.
var (
	errBackupKeyTryAgain    = errors.New("Not recorded yet: this organisation's keys are being updated. Wait a minute and scan a new code.")
	errBackupKeyTooOld      = errors.New("This machine cannot take a key yet. Update the organisation's Identity Agent, then scan a new code.")
	errBackupKeyUnsaid      = errors.New("The organisation did not confirm that your key is recorded. Scan a new code to be sure.")
	errBackupKeyNeverAgreed = errors.New("This organisation names you as an owner, and nothing shows that you agreed to own it, so nothing was sent.")
	errBackupKeyNotOwner    = errors.New("This device holds none of this organisation's owners, so it has no key to give.")
)

// readTheBackupKeyAsk checks what an Ask of action 11 says of itself: that it
// is whole, names this session, is signed by the organisation it names, and
// was served from where that organisation's key log is.
func readTheBackupKeyAsk(ctx AskContext) (aBackupKeyAskPayload, error) {
	var a aBackupKeyAskPayload
	if err := json.Unmarshal(ctx.AskBytes, &a); err != nil || a.V != "ASK1" || a.T != ActionGiveBackupKey ||
		!isABlake3Digest(a.Agent) || a.AgentOOBI == "" || a.SignerOOBI == "" || a.Nonce == "" || a.Dt == "" ||
		a.Expiry == "" || a.SessionToken == "" || a.Sig == "" {
		return a, errors.New("This request is incomplete. Scan a new code.")
	}
	if a.SessionToken != ctx.Token {
		return a, errors.New("This request names another session than the code that was scanned. Scan a new code.")
	}
	served, signed := whereAnAskIsFrom(ctx.Base, a.Agent, a.AgentOOBI, a.SignerOOBI)
	if !signed {
		return a, errors.New("This request is not signed by the organisation it names, so nothing was sent.")
	}
	if !served {
		return a, errors.New("This request was not served by the organisation it names, so nothing was sent. Scan the code the organisation shows.")
	}
	return a, login.CheckExpiry(a.Expiry, time.Now())
}

func (giveBackupKeyAsk) Preview(s *CoreServer, ctx AskContext) (GenericPreview, error) {
	a, err := readTheBackupKeyAsk(ctx)
	if err != nil {
		return GenericPreview{}, err
	}
	name := a.Agent
	if c, err := s.DataStore.GetContact(a.Agent); err == nil && c != nil && c.Alias != "" {
		name = c.Alias
	}
	return GenericPreview{
		T: ActionGiveBackupKey, Action: "give_backup_key",
		Title:        "Open this organisation's backups",
		Subtitle:     "Its backups will also open for you, as one of its owners.",
		Counterparty: a.Agent, CounterpartyName: name,
		Details:    []PreviewDetail{{Label: "What is sent", Value: "A public key. It only locks backups, and what opens them stays on this device."}},
		NoApproval: true,
	}, nil
}

func (giveBackupKeyAsk) Execute(s *CoreServer, ctx AskContext, d ScanDecision) (map[string]interface{}, error) {
	if !d.Approved {
		return map[string]interface{}{"ok": true, "declined": true}, nil
	}
	a, err := readTheBackupKeyAsk(ctx)
	if err != nil {
		return nil, err
	}
	org, err := s.theOrganisationAsItsWitnessesHoldIt(a.Agent, a.AgentOOBI)
	if err != nil {
		return nil, err
	}
	// The scan layer checked the signature with a key read from the address
	// alone. This is the key of the log the witnesses hold.
	if ok, err := login.VerifyAsk(ctx.AskBytes, a.Sig, org.machineKey); err != nil || !ok {
		return nil, errors.New("This request is not signed with the organisation's key in force, so nothing was sent.")
	}
	given, err := s.whatThisOwnerGives(org, askDigest(ctx.AskBytes))
	if err != nil {
		return nil, err
	}
	if err := giveTheBackupKey(strings.TrimRight(ctx.Base, "/"), a.Agent, given.aBackupKeyGiven, org.machineKey); err != nil {
		return nil, err
	}
	return map[string]interface{}{"ok": true, "recorded": true, "organisation": a.Agent, "owner_aid": given.owner}, nil
}

// anOrganisationRead is an organisation's key log as its witnesses hold it.
type anOrganisationRead struct {
	aid string
	// records are the log's events as signed, and kel their fields.
	records []map[string]interface{}
	kel     []map[string]interface{}
	newest  *keri.Event
	owners  []drivers.NamedOwner
	// machineKey is its Identity Agent's own key in force.
	machineKey []byte
}

// theOrganisationAsItsWitnessesHoldIt reads aid's key log from its witnesses,
// starting from the inception served at oobi, which the identifier is the
// digest of. A log served there that ends at another establishment event than
// the witnesses' is not signed under: one of the two is behind. An
// organisation that names no witness has only the log it serves.
func (s *CoreServer) theOrganisationAsItsWitnessesHoldIt(aid, oobi string) (*anOrganisationRead, error) {
	records, err := fetchKELWith(siteClient(15*time.Second, oobi), oobi)
	if err != nil || len(records) == 0 {
		return nil, errors.New("The organisation's key log could not be read, so nothing was sent. Try again.")
	}
	served, why := verifiedCopy(aid, records)
	if served == nil {
		return nil, fmt.Errorf("The organisation's key log does not check out, so nothing was sent: %s", why)
	}
	_, _, servedNewest, err := theLogOf(served)
	if err != nil {
		return nil, fmt.Errorf("The organisation's key log cannot be read, so nothing was sent: %w", err)
	}
	log := served
	start := served[:1]
	witnessed, err := s.readTheWitnessedLog(aid, start, witnessThresholdOfRecords(start), len(start))
	var two *recovery.ErrDuplicitousHistory
	switch {
	case errors.As(err, &two):
		return nil, errors.New("The organisation's witnesses hold two different key logs for it, so nothing was sent. Ask its other owners what happened.")
	case err != nil:
		return nil, errors.New("The organisation's witnesses could not be asked for its key log, so nothing was sent. Try again.")
	case !witnessed.noWitnesses:
		log = append(slices.Clone(start), witnessed.beyond...)
	}
	_, kel, newest, err := theLogOf(log)
	if err != nil {
		return nil, fmt.Errorf("The organisation's key log cannot be read, so nothing was sent: %w", err)
	}
	if newest.SAID != servedNewest.SAID {
		return nil, errBackupKeyTryAgain
	}
	owners, err := drivers.OwnersWithKeys(kel)
	if err != nil || len(owners) == 0 {
		return nil, errBackupKeyNotOwner
	}
	if len(newest.Keys) != len(owners)+1 {
		return nil, errors.New("The organisation's key log lists no key of its Identity Agent, so nothing was sent.")
	}
	machineKey, err := login.DecodeVerkey(newest.Keys[0])
	if err != nil {
		return nil, fmt.Errorf("The organisation's key cannot be read, so nothing was sent: %w", err)
	}
	return &anOrganisationRead{aid: aid, records: log, kel: kel, newest: newest, owners: owners, machineKey: machineKey}, nil
}

// aBackupKeyToGive is a signed statement and the owner identity it is of.
type aBackupKeyToGive struct {
	aBackupKeyGiven
	owner string
}

// whatThisOwnerGives is the statement giving org the key its backups are to be
// sealed to for the owner identity this device holds of it, answering the Ask
// of digest ask, signed with that owner's key as the log lists it now.
func (s *CoreServer) whatThisOwnerGives(org *anOrganisationRead, ask string) (aBackupKeyToGive, error) {
	none := aBackupKeyToGive{}
	owner, err := s.theOwnerIdentityTheLogNames(org.kel)
	if err != nil {
		return none, fmt.Errorf("Which owner this device is could not be read, so nothing was sent: %w", err)
	}
	at := slices.IndexFunc(org.owners, func(o drivers.NamedOwner) bool { return o.AID == owner })
	if owner == "" || at < 0 {
		return none, errBackupKeyNotOwner
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return none, fmt.Errorf("no root seed on this device: %w", err)
	}
	defer clear(root)
	if agreed, err := s.thisOwnerAgreed(root, org, owner); err != nil {
		return none, fmt.Errorf("Whether you own this organisation could not be read, so nothing was sent: %w", err)
	} else if !agreed {
		return none, errBackupKeyNeverAgreed
	}
	keys, ownerBytes, err := s.ownerBackupSealPublicKeys(owner)
	if err != nil || len(keys) != 1 {
		return none, errors.New("This device could not make its key for this organisation's backups, so nothing was sent.")
	}
	signer, err := theOwnerKeyListed(root, owner, org.owners[at].Key, len(org.kel))
	if err != nil {
		return none, err
	}
	defer zero(signer)
	text, err := aBackupKeyStatement{Organisation: org.aid, PriorSAID: org.newest.SAID, PriorSN: org.newest.SN, OwnerAID: owner,
		PublicKeyB64: keys[0], OwnerBytesB64: ownerBytes[0], Ask: ask}.text()
	if err != nil {
		return none, err
	}
	sig, err := login.SignString(string(text), signer.Seed())
	if err != nil {
		return none, errors.New("This device could not sign, so nothing was sent.")
	}
	return aBackupKeyToGive{aBackupKeyGiven{Statement: string(text), Signature: sig}, owner}, nil
}

// thisOwnerAgreed is whether owner, an owner identity of this device that org's
// log names, agreed to own org. A founding owner's own log anchors org. Anybody
// brought in signed, with the owner key it lists for them, the rotation that
// names them, and org's log carries that signature. That key must be one this
// device makes for owner: whoever writes a log says which key it lists, and
// could sign with one of their own. An owner identity whose own log is
// duplicitous, or that is given up, signs nothing here.
func (s *CoreServer) thisOwnerAgreed(root []byte, org *anOrganisationRead, owner string) (bool, error) {
	id, known, err := s.DataStore.MachineOwnerIdentity(owner)
	if err != nil || !known || id.GivenUpFor != "" || id.DuplicitousAt != nil {
		return false, err
	}
	if id.AnchoredM != "" {
		return id.AnchoredM == org.aid, nil
	}
	made := map[string]bool{}
	for g := range uint32(len(org.kel) + ownerKeySearchPastTheLast) {
		key, err := ownerKeyAt(root, owner, g)
		if err != nil {
			return false, err
		}
		made[iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))] = true
		zero(key)
	}
	for i, rec := range org.records {
		if t, _ := org.kel[i]["t"].(string); t != "rot" && t != "drt" {
			continue
		}
		owners, err := drivers.OwnersWithKeys(org.kel[:i+1])
		if err != nil {
			return false, err
		}
		for _, o := range owners {
			if o.AID == owner && made[o.Key] && isSignedWith(rec, o.Key) {
				return true, nil
			}
		}
	}
	return false, nil
}

// isSignedWith is whether one of the signatures rec carries over its event is
// by key.
func isSignedWith(rec map[string]interface{}, key string) bool {
	b64, _ := rec["raw_bytes_b64"].(string)
	raw, err := drivers.DecodeRawBytes(b64)
	if err != nil {
		return false
	}
	pub, err := login.DecodeVerkey(key)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return false
	}
	for _, sig := range drivers.RecordSignatures(rec) {
		if _, _, signature, err := iacrypto.DecodeIndexedEd25519SignatureQB64(sig); err == nil && ed25519.Verify(pub, raw, signature) {
			return true
		}
	}
	return false
}

// theOwnerKeyListed is the generation of owner's key that is listed, the key
// the organisation's log, events long, lists for them. The caller wipes it.
func theOwnerKeyListed(root []byte, owner, listed string, events int) (ed25519.PrivateKey, error) {
	for g := range uint32(events + ownerKeySearchPastTheLast) {
		key, err := ownerKeyAt(root, owner, g)
		if err != nil {
			return nil, err
		}
		if iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey)) == listed {
			return key, nil
		}
		zero(key)
	}
	return nil, errors.New("This device does not hold the key the organisation lists for you, so nothing was sent.")
}

// giveTheBackupKey posts given to the organisation at base, and is nil only
// once its Identity Agent, whose key is machineKey, has signed that it
// recorded exactly that statement.
func giveTheBackupKey(base, organisation string, given aBackupKeyGiven, machineKey []byte) error {
	raw, err := postAnswerToTheAsker(base+"/api/owner-backup-keys", given, 30*time.Second, true)
	var refused *answerRefused
	if errors.As(err, &refused) {
		return theBackupKeyWasRefused(refused)
	}
	if err != nil {
		return errBackupKeyUnsaid
	}
	var got aBackupKeyReceipt
	if json.Unmarshal(raw, &got) != nil || !theReceiptIsFor(organisation, given.Statement, got, machineKey) {
		return errBackupKeyUnsaid
	}
	return nil
}

// theReceiptIsFor is whether got is organisation's receipt for statement,
// exactly as sent, signed with machineKey.
func theReceiptIsFor(organisation, statement string, got aBackupKeyReceipt, machineKey []byte) bool {
	want, err := backupKeyReceiptText(organisation, statement)
	if err != nil || got.Receipt != string(want) {
		return false
	}
	ok, err := login.VerifyString(got.Receipt, got.Signature, machineKey)
	return err == nil && ok
}

// theBackupKeyWasRefused is what the person is told of a refusal. One without
// a code of this route's is from an Identity Agent that has no such route.
func theBackupKeyWasRefused(r *answerRefused) error {
	var said struct{ Error, Code string }
	_ = json.Unmarshal([]byte(r.why), &said)
	switch said.Code {
	case backupKeyRefusedLogDiffers:
		return errBackupKeyTryAgain
	case backupKeyRefusedAskNotOpen, backupKeyRefusedAskAnswered:
		return errors.New("This code has been used or is no longer open. Scan a new one.")
	case backupKeyRefusedMalformed, backupKeyRefusedOtherOrg, backupKeyRefusedNotAnOwner, backupKeyRefusedBadSignature, backupKeyRefusedKey:
		return fmt.Errorf("The organisation refused the key: %s", oneLineOf(said.Error))
	case backupKeyRefusedNotRecorded:
		return errBackupKeyUnsaid
	}
	switch r.status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return errBackupKeyTooOld
	}
	return errBackupKeyUnsaid
}
