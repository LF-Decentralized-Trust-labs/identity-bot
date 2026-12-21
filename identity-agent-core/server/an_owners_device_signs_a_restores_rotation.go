package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/login"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// An owner's device signs the recovery rotation of a restore it approved
// (ADR-087 Amendment 6, rule 9). The owners alone change an organisation's
// keys, so a restore by approval of an organisation cannot finish with the
// machine's signature: the machine names its new key, the owner's key and the
// owner's new pair in a rotation, signs it, and holds it; the owner's device
// reads it, checks every field against the identity's log as the witnesses
// hold it and against the keys only it can make, and signs it.
//
// The owner's key is made here, on the owner's device, from the device's own
// root seed, and nowhere else in a restore by approval: the machine being
// restored never holds it.

// anOwnersPartOfARestore is what the approval of a restore that goes live
// names of the owner's part of the recovery rotation: the key the owner
// reveals and the digests of its new pair. Empty where the identity's owners
// do not name its keys.
type anOwnersPartOfARestore struct {
	Key, NextDigest, NextPostQuantumDigest string
}

// theOwnersPartOfARestore makes, for the approval, the public half of the
// owner's part of the recovery rotation of the identity whose witnessed log
// is records.
func (s *CoreServer) theOwnersPartOfARestore(records []map[string]interface{}, ownerAID string) (anOwnersPartOfARestore, error) {
	if len(records) == 0 {
		// No log was read, so no owner's part can be named from it: the
		// machine refuses an approval that should have named one.
		return anOwnersPartOfARestore{}, nil
	}
	events, kel, newest, err := theLogOf(records)
	if err != nil {
		return anOwnersPartOfARestore{}, refusedAs("archive_not_in_log", "%v", err)
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		return anOwnersPartOfARestore{}, nil
	}
	if _, err := anOwnerWhoRestoresAlone(newest, owners, ownerAID); err != nil {
		if slices.ContainsFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == ownerAID }) {
			// This owner does not meet the threshold alone: the owners'
			// ceremony this owner opens at the rotation step makes the
			// rotation, so the approval names no owner key.
			return anOwnersPartOfARestore{}, nil
		}
		return anOwnersPartOfARestore{}, restoreRefusalOf(err)
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return anOwnersPartOfARestore{}, refusedAs("cannot_open", "this device has no root seed: %v", err)
	}
	defer clear(root)
	g, err := ownerGenerationIn(root, ownerAID, events)
	if err != nil {
		return anOwnersPartOfARestore{}, refusedAs("not_an_owner", "this device makes no key %s committed to: %v", ownerAID, err)
	}
	key, err := ownerKeyAt(root, ownerAID, g)
	if err != nil {
		return anOwnersPartOfARestore{}, err
	}
	pub := iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))
	zero(key)
	next, err := ownerCommitmentAt(root, ownerAID, g+1)
	if err != nil {
		return anOwnersPartOfARestore{}, err
	}
	return anOwnersPartOfARestore{Key: pub, NextDigest: next.Classical, NextPostQuantumDigest: next.PostQuantum}, nil
}

// theMachinesSignedAnswer asks a machine one of a restore exchange's signed
// questions and answers the fields of its answer, once the answer verifies
// under the machine's attested key and is about this exchange, this nonce
// and this role.
func theMachinesSignedAnswer(approved *store.RestoreApproval, path, role string) (map[string]string, error) {
	nonce := randomB64url()
	resp, err := restoreHTTP.Get(approved.MachineURL + "/api/restore/exchanges/" + approved.ExchangeID + path + "?nonce=" + nonce)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var answer struct {
		Answer    string `json:"answer"`
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRestoreRequest)).Decode(&answer); err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(approved.BackupSigningKey)
	if err != nil {
		return nil, err
	}
	if ok, err := login.VerifyString(answer.Answer, answer.Signature, key); err != nil || !ok {
		return nil, fmt.Errorf("the answer is not signed by the machine's attested key")
	}
	var fields map[string]string
	if err := json.Unmarshal([]byte(answer.Answer), &fields); err != nil {
		return nil, err
	}
	if fields["exchange_id"] != approved.ExchangeID || fields["nonce"] != nonce || fields["role"] != role {
		return nil, fmt.Errorf("the answer is not about this question")
	}
	return fields, nil
}

// signTheRestoresRotation signs, as the owner, the recovery rotation the
// machine holds for the restore this device approved, once every field of it
// is what the rules allow (ADR-087 Amendment 6, rules 6 and 9):
//
//   - it is a rotation of the identity approved, made from the tip of the
//     identity's log as its witnesses hold it now, and changes no witness and
//     no witness threshold;
//   - this owner meets the owners' threshold alone, and the rotation lists
//     the machine's new key, this owner's key of the generation the log
//     committed to with the pair after it, and every other owner exactly as
//     the log lists them, at the owners' thresholds in force
//     (whatRule6RefusesOf, with nobody removed).
//
// Anything else is not signed. The machine key it names is the attested
// machine's to choose; everything else is checked here.
//
// abandonEarlier is the person's confirmation that a different rotation this
// device signed from the same establishment event was never finished
// (keepTheRotationSigned): honoured only past its bound, and only where the
// witnesses show that no establishment event after that one is in force, by
// the rule every route that abandons uses (noLaterEstablishmentWitnessed).
func (s *CoreServer) signTheRestoresRotation(approved *store.RestoreApproval, abandonEarlier bool) error {
	_, err := s.takePartInTheRestoresRotation(approved, abandonEarlier)
	return err
}

// takePartInTheRestoresRotation is this device's part, as the approving
// owner, in the recovery rotation of the restore it approved: it signs the
// rotation the machine holds, where this owner meets the owners' threshold
// alone, or opens the owners' ceremony that makes it and answers that
// ceremony (openTheRestoresCeremonyAsTheApprover).
func (s *CoreServer) takePartInTheRestoresRotation(approved *store.RestoreApproval, abandonEarlier bool) (*OwnerCeremony, error) {
	fields, err := theMachinesSignedAnswer(approved, "/rotation", restoreRoleRotation)
	if err != nil {
		return nil, err
	}
	if fields["ceremony_id"] != "" {
		return s.openTheRestoresCeremonyAsTheApprover(approved, fields)
	}
	return nil, s.signTheHeldRotation(approved, fields, abandonEarlier)
}

// signTheHeldRotation signs the recovery rotation the machine answered in
// fields (signTheRestoresRotation).
func (s *CoreServer) signTheHeldRotation(approved *store.RestoreApproval, fields map[string]string, abandonEarlier bool) error {
	raw, err := base64.StdEncoding.DecodeString(fields["event_b64"])
	if err != nil {
		return fmt.Errorf("the rotation is unreadable: %w", err)
	}
	if err := s.theRestoresNewKeyIsAttested(approved, fields["machine_offer"], raw); err != nil {
		return err
	}
	start, err := s.whereTheIdentityStarted(approved.IdentityAID)
	if err != nil {
		return err
	}
	witnessed, err := s.readTheWitnessedLog(approved.IdentityAID, start, 1, len(start))
	if err != nil {
		return witnessedLogRefusal(err)
	}
	events, kel, newest, err := theLogOf(append(start, witnessed.beyond...))
	if err != nil {
		return err
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return fmt.Errorf("this device has no root seed: %w", err)
	}
	defer clear(root)
	key, at, err := theOwnersKeyForTheRotation(raw, root, approved.IdentityAID, approved.OwnerAID, events, kel, newest)
	if err != nil {
		return err
	}
	defer zero(key)
	// One rotation from each establishment event (whatThisDeviceSignedAt): a
	// recovery rotation is refused where this device already signed a
	// different rotation from the newest establishment event of the witnessed
	// log, at either place, through an invitation or another restore, and is
	// recorded before it is signed.
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return fmt.Errorf("the rotation is unreadable: %w", err)
	}
	from := establishmentOf(newest)
	if abandonEarlier {
		another, err := s.anotherSignedFrom(ev, from)
		if err != nil {
			return fmt.Errorf("this device could not read what it has signed for this organisation, so it will not sign: %w", err)
		}
		if another {
			if why, _ := s.noLaterEstablishmentWitnessed(approved.IdentityAID, append(start, witnessed.beyond...), from); why != "" {
				return fmt.Errorf("%s", why)
			}
		}
	}
	kept, err := s.keepTheRotationSigned(approved.OwnerAID, ev, from, at, abandonEarlier)
	switch {
	case errors.Is(err, store.ErrAnotherRotationSignedThere):
		return &anotherRotationSigned{fmt.Sprintf("%s. %s", anotherEventSignedThere(ev, from), anEarlierRotationMayBeAbandoned())}
	case errors.Is(err, store.ErrTheEarlierRotationIsTooRecent):
		return fmt.Errorf("%s", theEarlierRotationIsTooRecent())
	case errors.Is(err, store.ErrTheRotationWasAbandoned):
		return fmt.Errorf("%s", theRotationWasAbandoned)
	case err != nil:
		return fmt.Errorf("this device could not record what it is about to sign, so it did not sign it: %w", err)
	case kept != at:
		return fmt.Errorf("this device signed this rotation before with another key or at another place, so it does not sign it again here")
	}
	sig, err := keri.EncodeIndexedSignature(ed25519.Sign(key, raw), keri.SignaturePlace{Index: at.Index, Ondex: at.Ondex})
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"signature": sig})
	resp, err := restoreHTTP.Post(approved.MachineURL+"/api/restore/exchanges/"+approved.ExchangeID+"/rotation-signature",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		answer, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("the machine did not take the signature: %d %s", resp.StatusCode, answer)
	}
	return nil
}

// anotherRotationSigned is a refusal where this device already signed a
// different rotation from the same establishment event, which its person may
// abandon (refusedAsAnotherRotationSigned).
type anotherRotationSigned struct{ why string }

func (e *anotherRotationSigned) Error() string { return e.why }

// theRestoresNewKeyIsAttested is why this device does not sign the recovery
// rotation raw of the restore it approved, or nil: the machine key the
// rotation names must come with the machine's attestation of it
// (theNewMachineKeyIsAttested), made beside the key the restore's offer was
// attested with, so the hardware that vouches for the new key is the machine
// this device approved. No seed this device holds makes that key, so it is
// signed for only on that machine's word, as every new machine key is.
func (s *CoreServer) theRestoresNewKeyIsAttested(approved *store.RestoreApproval, machineOffer string, raw []byte) error {
	var offer pairingBeginResponse
	if machineOffer == "" || json.Unmarshal([]byte(machineOffer), &offer) != nil {
		return fmt.Errorf("the machine did not send its attestation of the new key the rotation names for it, so this device will not sign it")
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return fmt.Errorf("the rotation is unreadable: %w", err)
	}
	if len(ev.Keys) == 0 || ev.Keys[0] != offer.PublicKey {
		return fmt.Errorf("that rotation does not list the key the new machine offered as the machine's key")
	}
	return s.theRestoresNewKeyIsAttestedAs(approved, &offer)
}

// theRestoresNewKeyIsAttestedAs is why this device does not take offer as
// the new key of the machine it approved a restore onto, or nil: it is
// attested beside the key the approved restore was attested with, by the
// hardware this device accepts.
func (s *CoreServer) theRestoresNewKeyIsAttestedAs(approved *store.RestoreApproval, offer *pairingBeginResponse) error {
	if offer.BackupSigningKey != approved.BackupSigningKey {
		return fmt.Errorf("the attestation of the new machine key is not made beside the key the approved restore was attested with")
	}
	if why, _ := s.theNewMachineKeyIsAttested(offer, &keri.Event{Keys: []string{offer.PublicKey}}); why != "" {
		return fmt.Errorf("%s", why)
	}
	return nil
}

// theOwnersKeyForTheRotation checks the recovery rotation raw against the
// identity's verified log and the keys this owner's root seed makes, and
// answers the owner's key that signs it and where its signature goes. The
// caller wipes the key.
func theOwnersKeyForTheRotation(raw, root []byte, identity, owner string, events []*keri.Event,
	kel []map[string]interface{}, newest *keri.Event) (ed25519.PrivateKey, anOwnersSignaturePlace, error) {
	none := anOwnersSignaturePlace{}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		return nil, none, fmt.Errorf("the identity's log does not name owners who name its keys")
	}
	if _, err := anOwnerWhoRestoresAlone(newest, owners, owner); err != nil {
		return nil, none, fmt.Errorf("the identity's log does not let this owner restore it alone: %w", err)
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return nil, none, fmt.Errorf("the rotation is unreadable: %w", err)
	}
	tip := events[len(events)-1]
	var body struct {
		Bt string `json:"bt"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, none, fmt.Errorf("the rotation is unreadable: %w", err)
	}
	inForce, _ := kel[len(kel)-1]["bt"].(string)
	for i := len(events) - 1; i >= 0; i-- {
		if events[i].Establishment() {
			inForce, _ = kel[i]["bt"].(string)
			break
		}
	}
	switch {
	case ev.Ilk != "rot" || ev.Identifier != identity:
		return nil, none, fmt.Errorf("it is not a rotation of %s", identity)
	case ev.PriorSAID != tip.SAID || ev.SN != tip.SN+1:
		return nil, none, fmt.Errorf("it is not made from the tip of the log the witnesses hold, %s at %s", tip.SAID, strconv.FormatUint(tip.SN, 16))
	case len(ev.WitnessCut) != 0 || len(ev.WitnessAdd) != 0 || body.Bt != inForce:
		return nil, none, fmt.Errorf("it changes the identity's witnesses or their threshold")
	}
	nt, err := theNextThresholdOf(newest)
	if err != nil {
		return nil, none, err
	}
	threshold, err := theOwnersThresholdInForce(nt, len(owners))
	if err != nil {
		return nil, none, err
	}
	// A recovery rotation keeps the owners and their threshold: nobody is
	// removed, and the machine's key is the attested machine's.
	at, why := whatRule6RefusesOf(root, owner, events, kel, newest, raw, ev, ceremonyAgreed{Threshold: threshold})
	if why == aHandOverIsNotSignedYet {
		return nil, none, refusedAs(refusedAsAHandOverNotSignedYet, "%s", why)
	}
	if why != "" {
		return nil, none, fmt.Errorf("%s", why)
	}
	// The restoring owner's key and pair are named in the approval its
	// identity signed, and this device makes them. No other owner binds
	// anything in a restore, so a recovery rotation that reveals another
	// owner's key is refused.
	if why := theRevealingOwnersUnbound(kel, raw, owner, nil); why != "" {
		return nil, none, refusedAs(refusedAsARevealingOwnerUnbound, "%s", why)
	}
	// Rule 6 refuses a rotation that lists no machine key first while
	// hand-overs are not built: this holds a restore to one once they are.
	if len(ev.Keys) != len(owners)+1 {
		return nil, none, fmt.Errorf("it lists no machine key")
	}
	key, err := ownerKeyAt(root, owner, at.Generation)
	if err != nil {
		return nil, none, err
	}
	return key, at, nil
}

// restoreOutcomeAsk is how often a device that approved a restore asks what
// became of it, while it follows the restore by itself. A test shortens it
// (setFor) so it need not wait.
var restoreOutcomeAsk = settingOf(2 * time.Second)

// followTheRestoreToItsRotation asks what became of a restore this device
// approved until the machine holds its recovery rotation for the owner's
// signature, and signs it. It stops when the restore ends, or after the life
// of a look: past that, the device signs when it is next asked the outcome
// (handleRestoreDeviceOutcome).
func (s *CoreServer) followTheRestoreToItsRotation(ctx context.Context, approved *store.RestoreApproval) {
	deadline := time.Now().Add(restoreLookLife)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(restoreOutcomeAsk.get()):
		}
		state, _, err := askWhatBecameOfIt(approved)
		if err != nil {
			continue
		}
		switch state {
		case restoreStateAwaitingOwners:
			if err := s.signTheRestoresRotation(approved, false); err != nil {
				log.Printf("[restore] the recovery rotation of %s was not signed: %v", approved.IdentityAID, err)
				continue
			}
			return
		case restoreStateOpening, restoreStateRestoring, restoreStateOffered:
		default:
			return
		}
	}
}
