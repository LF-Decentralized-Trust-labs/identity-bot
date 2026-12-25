package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/keriengine"
	"identity-agent-core/recovery"
	"identity-agent-core/store"
)

// A restore's recovery rotation of an organisation is named by its owners
// (ADR-087 Amendment 6, rule 9). The machine never rotates alone and never
// commits to a next key of its own: the rotation lists a new machine key, which
// signs it, then each owner's key revealed, which signs it to the next-keys
// threshold the event before set; its next keys are the owners' new pairs and
// nothing else, and it names the owners again, in the same order, because an
// establishment event that names none has no owners (rule 7).
//
// An organisation is restored only by an owner's approval (ADR-029
// Amendment 12): an owner's recovery words restore that owner's own identity
// and are never typed into a machine (recovery.ErrTheOwnersApproveThisRestore).
// The approval names the owner's key and its new pair, the machine prepares
// and signs the rotation, and it waits for the owner's device to sign it too
// (handleRestoreRotation, handleRestoreRotationSignature). Where the approving
// owner does not meet the owners' threshold alone, the owners' ceremony that
// owner opens makes the rotation instead
// (a_restore_is_made_by_the_owners_ceremony.go). The machine never holds an
// owner's key.

// codeOtherOwnersMustSign refuses a restore of an organisation approved by an
// identity that is not one of its owners: it neither signs the recovery
// rotation nor opens the owners' ceremony. Inside this package it also marks
// an owner who does not meet the owners' threshold alone, whose restore the
// owners' ceremony makes instead (theRestoresCeremonyAwaited).
const codeOtherOwnersMustSign = "other_owners_must_sign"

// codeNotAnOwner refuses a request from an identity the organisation's log
// does not name as an owner.
const codeNotAnOwner = "not_an_owner"

// ownersWhoNameTheMachinesKey is the owners of a log whose newest
// establishment event has the rules' shape: the machine's key first, then one
// key per owner, and next keys that are only the owners' pairs. Anything else
// (a person's own identity, which names no owner, or a log handed to its
// owners, which lists no machine key) answers false, and is rotated as before.
func ownersWhoNameTheMachinesKey(kel []map[string]interface{}) ([]drivers.NamedOwner, bool) {
	owners, err := drivers.OwnersWithKeys(kel)
	if err != nil || len(owners) == 0 {
		return nil, false
	}
	for i := len(kel) - 1; i >= 0; i-- {
		switch kel[i]["t"] {
		case "icp", "rot", "dip", "drt":
			n := 0
			switch keys := kel[i]["k"].(type) {
			case []interface{}:
				n = len(keys)
			case []string:
				n = len(keys)
			}
			return owners, n == len(owners)+1
		}
	}
	return nil, false
}

// theRecoveryRotationsOwnerKeys is one owner's part of a recovery rotation:
// the key it reveals, the place in the event before's next keys of the digest
// that key opens, and its new pair. The owner's own device signs it.
type theRecoveryRotationsOwnerKeys struct {
	Key   string
	Ondex int
	Next  []string
}

// anOwnerWhoRestoresAlone is the place of the owner aid among owners, once
// that owner, revealing their pair, meets the threshold the newest
// establishment event set alone. Any other is refused: aid not an owner, or
// one whose co-owners must take part too (other_owners_must_sign).
func anOwnerWhoRestoresAlone(newest *keri.Event, owners []drivers.NamedOwner, aid string) (int, error) {
	j := slices.IndexFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == aid })
	if j < 0 {
		return -1, &recovery.ErrTheOwnersMustSign{Code: codeOtherOwnersMustSign,
			Reason: "the owner restoring this identity is not one it names"}
	}
	nt, err := theNextThresholdOf(newest)
	if err != nil || !anOwnerAloneMeetsIt(nt, j) {
		return -1, theOtherOwnersMustSign(len(owners))
	}
	return j, nil
}

// theRecoveryRotationsKeyState is the key state a recovery rotation lists: the
// machine's new key, the owner at place who takes part revealing part.Key with
// their new pair, and every other owner carried forward exactly as the log
// lists them, at the threshold in force.
func theRecoveryRotationsKeyState(newest *keri.Event, owners []drivers.NamedOwner, who int, part *theRecoveryRotationsOwnerKeys, machineKey string) (theOwnersKeyState, error) {
	nt, err := theNextThresholdOf(newest)
	if err != nil {
		return theOwnersKeyState{}, err
	}
	threshold, err := theOwnersThresholdInForce(nt, len(owners))
	if err != nil {
		return theOwnersKeyState{}, err
	}
	ks := theOwnersKeyState{MachineKey: machineKey, Threshold: threshold}
	for j, o := range owners {
		if j == who {
			ks.Owners = append(ks.Owners, anOwnersPlace{AID: o.AID, Key: part.Key, Next: part.Next})
			continue
		}
		ks.Owners = append(ks.Owners, anOwnersPlace{AID: o.AID, Key: o.Key, Next: o.Next, Carried: true})
	}
	return ks, nil
}

// placeOfItsDigest is the place in next of the digest of key.
func placeOfItsDigest(key string, next []string) (int, bool) {
	d, err := iacrypto.NextKeyDigest(key)
	if err != nil {
		return 0, false
	}
	for i, n := range next {
		if n == d {
			return i, true
		}
	}
	return 0, false
}

// aRecoveryRotationTheOwnersName makes the recovery rotation of the restored
// organisation aid, whose owners name its keys, by an owner's approval: it is
// signed by the machine's new key, held, and answered as waiting for the
// owners (recovery.ErrAwaitingOwners).
func (s *CoreServer) aRecoveryRotationTheOwnersName(aid string, owners []drivers.NamedOwner, with recovery.RotateWith) (*recovery.RotationResult, error) {
	committer, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return nil, fmt.Errorf("no KERI engine here prepares events")
	}
	stored, err := s.DataStore.GetEvents(aid)
	if err != nil || len(stored) == 0 {
		return nil, fmt.Errorf("the restored key log could not be read: %v", err)
	}
	events := make([]*keri.Event, 0, len(stored))
	var newest *keri.Event
	for _, rec := range stored {
		raw, err := base64.StdEncoding.DecodeString(rec.RawBytesB64)
		if err != nil {
			return nil, fmt.Errorf("the restored key log holds an unreadable event at %d", rec.SequenceNumber)
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return nil, err
		}
		events = append(events, ev)
		if ev.Establishment() {
			newest = ev
		}
	}
	tip := events[len(events)-1]

	// The machine's new key: the next generation of the identity's own path,
	// through a salt this machine made, so the machine it replaces cannot
	// make it. It signs the rotation it is named in, and commits to nothing.
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return nil, fmt.Errorf("this machine holds no identity to rotate")
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return nil, fmt.Errorf("no key material to derive from: %w", err)
	}
	defer clear(root)
	path := ownKeyPathOf(identity)
	current, err := path.SigningSeed(root, identity.KeyGeneration)
	if err != nil {
		return nil, err
	}
	inForce := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(current).Public().(ed25519.PublicKey))
	clear(current)
	// Read by place on purpose: the machine's own key is listed first
	// whenever the log lists it (ADR-087 Amendment 6).
	if inForce != newest.Keys[0] {
		return nil, recovery.ErrKeyHeldElsewhere
	}
	machineSeed, err := s.theRestoredMachinesNewSeed(identity, root)
	if err != nil {
		return nil, err
	}
	defer clear(machineSeed)
	machineKey := iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(machineSeed).Public().(ed25519.PublicKey))

	// An approving owner who does not meet the owners' threshold alone
	// opens the owners' ceremony, which makes the rotation: the machine names
	// its new key and the ceremony, and waits for the opening.
	approval, err := s.theApprovalOfTheRestore(with.SessionID)
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == approval.OwnerAID }) {
		if _, err := anOwnerWhoRestoresAlone(newest, owners, approval.OwnerAID); err != nil {
			if names, _ := approval.namesTheOwnersKeys(); names {
				return nil, &recovery.ErrTheOwnersMustSign{Code: codeOwnerKeyNotCommitted,
					Reason: "the owners' ceremony makes this rotation, and the approval names an owner key"}
			}
			return nil, theRestoresCeremonyAwaited(with, establishmentOf(newest).SAID, machineKey)
		}
	}

	// The owner who takes part alone: the one that approved, who meets the
	// owners' threshold alone; every other owner is carried forward exactly
	// as the log lists them.
	part, who, err := s.ownersPartFromTheApproval(with.SessionID, owners, newest.NextDigest)
	if err != nil {
		return nil, err
	}
	if _, err := anOwnerWhoRestoresAlone(newest, owners, owners[who].AID); err != nil {
		return nil, err
	}
	ks, err := theRecoveryRotationsKeyState(newest, owners, who, part, machineKey)
	if err != nil {
		return nil, err
	}
	keys, kt, next, nt, anchors, err := ks.rotation()
	if err != nil {
		return nil, fmt.Errorf("the recovery rotation's key state: %w", err)
	}
	p, err := committer.Prepare(keriengine.PrepareRequest{Name: aid, Ilk: "rot",
		Keys: keys, Kt: kt, Next: next, Nt: nt, Anchors: anchors,
		After: &keriengine.Place{SN: int(tip.SN), SAID: tip.SAID}})
	if err != nil {
		return nil, fmt.Errorf("the recovery rotation could not be prepared: %w", err)
	}
	sigs, err := theMachinesSignature(p.Raw, machineSeed)
	if err != nil {
		return nil, err
	}
	ev, err := keri.ParseEvent(p.Raw)
	if err != nil {
		return nil, err
	}
	res, err := s.commitAndNote(committer, aid, p.Raw, ev, sigs)
	if err != nil {
		return nil, fmt.Errorf("the recovery rotation was refused: %w", err)
	}
	switch res.Status {
	case "recorded", "already_recorded":
	default:
		return nil, &recovery.ErrAwaitingOwners{AwaitingOwners: recovery.AwaitingOwners{
			EventB64: base64.StdEncoding.EncodeToString(p.Raw), SAID: p.Hint.D}}
	}
	return &recovery.RotationResult{AID: aid, NewPublicKey: machineKey, SequenceNumber: res.SN,
		RotatedAt: time.Now().UTC().Format(time.RFC3339)}, nil
}

// theMachinesSignature is the machine's new key's signature of a recovery
// rotation: at place 0 of its keys, opening no digest, since the machine
// committed to none.
func theMachinesSignature(raw, machineSeed []byte) ([]string, error) {
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(ed25519.NewKeyFromSeed(machineSeed), raw),
		keri.SignaturePlace{Index: 0, CurrentOnly: true})
	if err != nil {
		return nil, err
	}
	return []string{sig}, nil
}

// errNoApprovalForTheRotation is a restore by approval whose approval this
// machine does not hold.
var errNoApprovalForTheRotation = &recovery.ErrTheOwnersMustSign{Code: codeOwnerKeyNotCommitted,
	Reason: "this machine holds no approval naming the owner's keys for this restore"}

// codeOwnerKeyNotCommitted refuses a restore by approval whose approval names
// no owner key, or one the identity's owner did not commit to.
const codeOwnerKeyNotCommitted = "owner_key_not_committed"

// codeOwnerDidNotSign refuses a restore whose recovery rotation the owner's
// device did not sign in the time a restore waits.
const codeOwnerDidNotSign = recovery.TheOwnerDidNotSign

// theApprovalOfTheRestore is the approval kept with the restore exchange
// whose session is sessionID: what the owner identity signed, read back from
// the store, so it is the same after a restart.
func (s *CoreServer) theApprovalOfTheRestore(sessionID string) (*restoreApproval, error) {
	ex, err := s.DataStore.LiveExchange()
	if err != nil || !isARestoreKind(ex.Kind) || recovery.SessionIDFor(ex.ID) != sessionID {
		return nil, errNoApprovalForTheRotation
	}
	approval, err := readRestoreApproval(ex.SignedText)
	if err != nil {
		return nil, errNoApprovalForTheRotation
	}
	return &approval, nil
}

// ownersPartFromTheApproval is the approving owner's part of a restore by
// approval's rotation, and that owner's place among owners, as the approval
// kept with its exchange names it: the key the owner reveals, which must open
// the digest the owner committed to, and its new pair. The machine holds no
// owner key, so it carries no signer: the owner's device signs the rotation
// itself.
func (s *CoreServer) ownersPartFromTheApproval(sessionID string, owners []drivers.NamedOwner, priorNext []string) (*theRecoveryRotationsOwnerKeys, int, error) {
	approval, err := s.theApprovalOfTheRestore(sessionID)
	if err != nil {
		return nil, -1, err
	}
	who := slices.IndexFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == approval.OwnerAID })
	if who < 0 {
		return nil, -1, &recovery.ErrTheOwnersMustSign{Code: codeOtherOwnersMustSign,
			Reason: "the owner that approved this restore is not one this identity names"}
	}
	ondex, err := theApprovedOwnerKeysPlace(*approval, owners[who], priorNext)
	if err != nil {
		return nil, -1, err
	}
	return &theRecoveryRotationsOwnerKeys{Key: approval.OwnerKey, Ondex: ondex,
		Next: []string{approval.OwnerNextDigest, approval.OwnerNextPostQuantumDigest}}, who, nil
}

// theApprovedOwnerKeysPlace is the place, in the next keys of the newest
// establishment event, of the digest the approval's owner key opens. Refused
// (owner_key_not_committed) where the approval names no owner key or new
// pair, or a key that does not open the classical digest this owner committed
// to: the engine would refuse the rotation later, after the import.
func theApprovedOwnerKeysPlace(approval restoreApproval, owner drivers.NamedOwner, priorNext []string) (int, error) {
	if names, whole := approval.namesTheOwnersKeys(); !names || !whole {
		return 0, &recovery.ErrTheOwnersMustSign{Code: codeOwnerKeyNotCommitted,
			Reason: "the approval names no owner key and new pair for the recovery rotation"}
	}
	ondex, ok := placeOfItsDigest(approval.OwnerKey, priorNext)
	if !ok || len(owner.Next) == 0 || priorNext[ondex] != owner.Next[0] {
		return 0, &recovery.ErrTheOwnersMustSign{Code: codeOwnerKeyNotCommitted,
			Reason: "the approval's owner key is not the one " + owner.AID + " committed to"}
	}
	return ondex, nil
}

// theOtherOwnersMustSign refuses a recovery rotation the owner restoring the
// identity cannot make alone: of its n owners, more than one must take part,
// and only each owner's own device makes its new pair.
func theOtherOwnersMustSign(n int) error {
	return &recovery.ErrTheOwnersMustSign{Code: codeOtherOwnersMustSign,
		Reason: fmt.Sprintf("this identity names %d owners and the owner restoring it does not meet their threshold alone, "+
			"so the others must take part in its recovery rotation", n)}
}

// theApprovalNamesTheKeyTheOwnerCommittedTo is the machine's check, before a
// restore by approval that goes live writes anything, of the owner's part the
// approval names: where the owners name the identity's keys it must name the
// key the approving owner committed to, and that owner must meet the owners'
// threshold alone; for any other identity it names none.
func theApprovalNamesTheKeyTheOwnerCommittedTo(records []map[string]interface{}, approval restoreApproval) *restoreRefusal {
	_, kel, newest, err := theLogOf(records)
	if err != nil {
		return refusedAs("not_this_identity", "%v", err)
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		if names, _ := approval.namesTheOwnersKeys(); names {
			return refusedAs(codeOwnerKeyNotCommitted, "the approval names an owner key, and no owner names this identity's keys")
		}
		return nil
	}
	who, err := anOwnerWhoRestoresAlone(newest, owners, approval.OwnerAID)
	if err != nil && slices.ContainsFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == approval.OwnerAID }) {
		// The owners' ceremony makes this rotation: the approval names no
		// owner key (theRestoresCeremonyAwaited).
		if names, _ := approval.namesTheOwnersKeys(); names {
			return refusedAs(codeOwnerKeyNotCommitted, "the owners' ceremony makes this rotation, and the approval names an owner key")
		}
		return nil
	}
	if err != nil {
		return restoreRefusalOf(err)
	}
	if _, err := theApprovedOwnerKeysPlace(approval, owners[who], newest.NextDigest); err != nil {
		return restoreRefusalOf(err)
	}
	return nil
}

// theLogOf reads the records of a verified log: its events, their fields, and
// its newest establishment event.
func theLogOf(records []map[string]interface{}) (events []*keri.Event, kel []map[string]interface{}, newest *keri.Event, err error) {
	for _, rec := range records {
		b64, _ := rec["raw_bytes_b64"].(string)
		raw, err := drivers.DecodeRawBytes(b64)
		if err != nil {
			return nil, nil, nil, err
		}
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			return nil, nil, nil, err
		}
		var fields map[string]interface{}
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, nil, nil, err
		}
		events, kel = append(events, ev), append(kel, fields)
		if ev.Establishment() {
			newest = ev
		}
	}
	if newest == nil {
		return nil, nil, nil, fmt.Errorf("the log holds no establishment event")
	}
	return events, kel, newest, nil
}

// whatTheOwnersOfARestoreRefuse is what refuses a restore by approval that
// goes live for the owners the identity's log names, before anything is
// approved or written. Where the owners name the identity's keys, the
// recovery rotation is made by the approving owner alone where they meet the
// owners' threshold alone, and otherwise by the owners' ceremony the approving
// owner opens (theRestoresCeremonyAwaited); that the approver is an owner is proved by both
// logs in the ownership check (not_owned), and by the machine again where it
// reads the approval's owner key (theApprovalNamesTheKeyTheOwnerCommittedTo). Any other log whose
// key state holds more than one key is refused (more_than_one_key): a
// recovery rotation made with the machine's key alone would drop or could
// not make it.
func whatTheOwnersOfARestoreRefuse(records []map[string]interface{}, sn, approver string) *restoreRefusal {
	if _, kel, _, err := theLogOf(records); err == nil {
		if _, ok := ownersWhoNameTheMachinesKey(kel); ok {
			// An approver who is an owner restores alone where they meet the
			// threshold alone, and otherwise opens the owners' ceremony at
			// the rotation step. Whether the approver is an owner at all is
			// the ownership check's to say (not_owned), which both the device
			// and the machine make next.
			return nil
		}
	}
	if place, ok := placeInRecords(records, sn); ok && len(place.Keys) > 1 {
		return refusedAs("more_than_one_key", "the identity's key state holds %d keys, and a restore rotates with the machine's alone", len(place.Keys))
	}
	return nil
}

// --- the owner's device signs the rotation a restore by approval holds ---

// restoreRoleRotation is the role of the machine's signed answer carrying the
// recovery rotation it holds for the owner's signature.
const restoreRoleRotation = "restore_rotation"

// restoreRotationText is the machine's answer to an owner's device asking for
// the recovery rotation a restore holds, in the one form: the rotation, and
// machineOffer, the machine's attestation of the new key the rotation names
// for it (theRestoresNewKeyOffer), as JSON.
func restoreRotationText(eventB64, machineOffer, exchangeID, nonce string) ([]byte, error) {
	return oneform.Text(map[string]string{"event_b64": eventB64, "machine_offer": machineOffer,
		"exchange_id": exchangeID, "nonce": nonce, "role": restoreRoleRotation})
}

// theRestoresNewKeyOffer is this machine's hardware vouching for the new key
// the recovery rotation it holds names for it, beside the key the restore's
// offer was attested with (statusKey's public half): every new machine key an
// owner's device signs comes with its attestation (theNewMachineKeyIsAttested),
// a restore's as much as a ceremony's. The attestation is empty where the
// machine is not sealed hardware, which the owner's device judges.
func theRestoresNewKeyOffer(eventB64 string, statusKey []byte) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(eventB64)
	if err != nil {
		return "", err
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return "", err
	}
	if len(ev.Keys) == 0 {
		return "", fmt.Errorf("the rotation lists no key")
	}
	// The machine's own key, listed first by place (ADR-087 Amendment 6).
	return theRestoresNewKeyOfferFor(ev.Keys[0], statusKey)
}

// publicHalf is the public key of an Ed25519 seed.
func publicHalf(seed []byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

var theOwnersSignedOf sync.Map // *CoreServer -> chan struct{}

// theOwnersSigned wakes a restore that waits for its owner's signature, once
// the signature has been recorded.
func (s *CoreServer) theOwnersSigned() chan struct{} {
	v, _ := theOwnersSignedOf.LoadOrStore(s, make(chan struct{}, 1))
	return v.(chan struct{})
}

// theRotationARestoreHolds is the recovery rotation the restore exchange id
// made, signed and holds for its owner's signature, or nil.
func (s *CoreServer) theRotationARestoreHolds(id string) *recovery.AwaitingOwners {
	if s.DataStore == nil {
		return nil
	}
	ex, err := s.DataStore.FoundingExchange(id)
	if err != nil || ex.Kind != store.ExchangeKindRestoreIdentity || ex.State != restoreStateRestoring || ex.Refusal != "" {
		return nil
	}
	sess, err := s.recoveryService().GetSession(recovery.SessionIDFor(id))
	if err != nil || sess.AwaitingOwners == nil || sess.RotationDone {
		return nil
	}
	return sess.AwaitingOwners
}

// handleRestoreRotation answers an owner's device with the recovery rotation
// a restore by approval holds for its signature: public bytes, in an answer
// signed by the key the restore's offer was attested with, over the asker's
// nonce. The device checks every field of the rotation itself before it signs
// (signTheRestoresRotation).
func (s *CoreServer) handleRestoreRotation(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	nonce := r.URL.Query().Get("nonce")
	if nonce == "" || len(nonce) > 128 || len(id) > 128 {
		writeError(w, http.StatusBadRequest, "A nonce is needed", "ask with ?nonce= a fresh random value of at most 128 characters")
		return
	}
	held := s.theRotationARestoreHolds(id)
	if held == nil {
		writeError(w, http.StatusNotFound, "No rotation waits", "this restore holds no recovery rotation for an owner to sign")
		return
	}
	seed, err := s.restoreStatusKey(id)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "This machine cannot sign its answer", err.Error())
		return
	}
	var offer string
	if held.Ceremony != "" {
		offer, err = theRestoresNewKeyOfferFor(held.MachineKey, seed)
	} else {
		offer, err = theRestoresNewKeyOffer(held.EventB64, seed)
	}
	if err != nil {
		clear(seed)
		writeError(w, http.StatusInternalServerError, "This machine cannot say what it holds", err.Error())
		return
	}
	var text []byte
	if held.Ceremony != "" {
		// The restore waits for the owners' ceremony the approving owner
		// opens (a_restore_is_made_by_the_owners_ceremony.go).
		text, err = restoreCeremonyAnswerText(held, offer, id, nonce)
	} else {
		text, err = restoreRotationText(held.EventB64, offer, id, nonce)
	}
	if err != nil {
		clear(seed)
		writeError(w, http.StatusBadRequest, "This question cannot be answered", err.Error())
		return
	}
	sig, err := signEventBytes(text, seed)
	clear(seed)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "This machine cannot sign its answer", err.Error())
		return
	}
	writeJSON(w, map[string]string{"answer": string(text), "signature": sig})
}

// handleRestoreRotationSignature takes the owner's signature of the recovery
// rotation a restore holds. The bytes signed are the ones this machine made
// and kept with the restore's session, never ones the caller sends. The
// machine signs them again with its new key and commits both signatures: the
// engine checks the owner's against the key the rotation reveals and the
// digest the owner committed to, and records nothing otherwise. One side is
// enough to call this, because the signature is the proof: only the holder
// of the owner's key makes one the engine takes.
func (s *CoreServer) handleRestoreRotationSignature(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Signature string `json:"signature"`
		// Opening is the approving owner's opening of the owners' ceremony,
		// where the restore waits for one.
		Opening *aRestoreOpening `json:"opening"`
	}
	if len(id) > 128 || json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRestoreRequest)).Decode(&body) != nil {
		writeError(w, http.StatusBadRequest, "Invalid request", "send {\"signature\"} or {\"opening\"}")
		return
	}
	held := s.theRotationARestoreHolds(id)
	if held == nil {
		writeError(w, http.StatusNotFound, "No rotation waits", "this restore holds no recovery rotation for an owner to sign")
		return
	}
	if held.Ceremony != "" {
		c, refusal, status := s.openTheRestoresCeremony(r, id, held, body.Opening)
		if refusal != nil {
			writeRestoreRefusal(w, status, refusal)
			return
		}
		writeJSON(w, map[string]any{"ceremony": c})
		return
	}
	status := ""
	err := s.recoveryService().RecordTheOwnersSignature(recovery.SessionIDFor(id), func(held recovery.AwaitingOwners) error {
		var err error
		status, err = s.recordTheOwnersSignature(&held, body.Signature)
		return err
	})
	var puttingBack *recovery.ErrPuttingBack
	switch {
	case errors.Is(err, recovery.ErrNoSuchSession), errors.Is(err, recovery.ErrNoRotationWaits):
		writeError(w, http.StatusNotFound, "No rotation waits", recovery.ErrNoRotationWaits.Error())
		return
	case errors.As(err, &puttingBack), errors.Is(err, recovery.ErrActivationInProgress):
		writeError(w, http.StatusConflict, "Not signed now", err.Error())
		return
	case err != nil:
		writeRestoreRefusal(w, http.StatusUnprocessableEntity, refusedAs("signature_invalid", "%v", err))
		return
	}
	select {
	case s.theOwnersSigned() <- struct{}{}:
	default:
	}
	writeJSON(w, map[string]string{"status": status})
}

// recordTheOwnersSignature commits the held recovery rotation with the
// machine's signature and the owner's.
func (s *CoreServer) recordTheOwnersSignature(held *recovery.AwaitingOwners, ownerSig string) (string, error) {
	committer, ok := s.KeriDriver.(eventCommitter)
	if !ok {
		return "", fmt.Errorf("no KERI engine here commits events")
	}
	raw, err := base64.StdEncoding.DecodeString(held.EventB64)
	if err != nil {
		return "", err
	}
	ev, err := keri.ParseEvent(raw)
	var fields map[string]interface{}
	if err != nil || ev.Ilk != "rot" || json.Unmarshal(raw, &fields) != nil {
		return "", fmt.Errorf("the held event is not a recovery rotation the owners name")
	}
	// The machine's new key first, then one key per owner the rotation
	// names (aRecoveryRotationTheOwnersName): the owner who approved reveals
	// their key at their own place, and every other owner is carried.
	if named, _, err := drivers.OwnerSetFromEvent(fields); err != nil || len(named) == 0 || len(ev.Keys) != len(named)+1 {
		return "", fmt.Errorf("the held event is not a recovery rotation the owners name")
	}
	sig, err := keri.ParseIndexedSignature(ownerSig)
	if err != nil || sig.At.Index < 1 || sig.At.Index >= len(ev.Keys) || sig.At.CurrentOnly ||
		!s.theKeyAtRevealsACommitment(ev, sig.At.Index) {
		return "", fmt.Errorf("the signature is not the approving owner's, at the place of the key the rotation reveals for them")
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil || identity.AID != ev.Identifier {
		return "", fmt.Errorf("this machine does not hold the identity the rotation is of")
	}
	root, err := storedRootSeed(s.DataDir)
	if err != nil {
		return "", fmt.Errorf("no key material to derive from: %w", err)
	}
	defer clear(root)
	// The machine's new key is the generation after the one in force when
	// the rotation was made, through the salt this machine made; once the
	// rotation is recorded it is the one in force, and a signature sent again
	// finds it there.
	var sigs []string
	if salt, seed, ok := s.theRestoredSaltMakes(identity, ev.Keys[0]); ok {
		clear(salt)
		sigs, err = theMachinesSignature(raw, seed)
		clear(seed)
	} else if seed, gerr := ownKeyPathOf(identity).SigningSeed(root, identity.KeyGeneration); gerr == nil {
		if iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)) == ev.Keys[0] {
			sigs, err = theMachinesSignature(raw, seed)
		}
		clear(seed)
	}
	if err != nil {
		return "", err
	}
	if sigs == nil {
		return "", fmt.Errorf("the rotation's machine key is not one this machine makes")
	}
	res, err := s.commitAndNote(committer, ev.Identifier, raw, ev, append(sigs, ownerSig))
	if err != nil {
		return "", err
	}
	if res.Status != "recorded" && res.Status != "already_recorded" {
		return "", fmt.Errorf("the rotation is %s", res.Status)
	}
	return res.Status, nil
}

// theKeyAtRevealsACommitment reports whether the key at place index of the
// rotation ev opens a digest the newest establishment event before it
// committed to: the key of the owner who takes part, never a carried owner's
// key in force.
func (s *CoreServer) theKeyAtRevealsACommitment(ev *keri.Event, index int) bool {
	stored, err := s.DataStore.GetEvents(ev.Identifier)
	if err != nil {
		return false
	}
	var before *keri.Event
	for _, rec := range stored {
		raw, err := base64.StdEncoding.DecodeString(rec.RawBytesB64)
		if err != nil {
			return false
		}
		e, err := keri.ParseEvent(raw)
		if err != nil {
			return false
		}
		if e.SN < ev.SN && e.Establishment() {
			before = e
		}
	}
	if before == nil {
		return false
	}
	_, ok := placeOfItsDigest(ev.Keys[index], before.NextDigest)
	return ok
}
