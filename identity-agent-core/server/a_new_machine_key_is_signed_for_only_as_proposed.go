package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"slices"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/login"

	keri "github.com/grapeid/keri-go"
)

// AN OWNER'S DEVICE SIGNS FOR A NEW MACHINE KEY ONLY AS IT WAS PROPOSED
// (ADR-087 Amendment 6, rule 9).
//
// A rotation that lists a machine key other than the one in force moves the
// organisation to another key. The attestation (theNewMachineKeyIsAttested)
// shows the new key is held in sealed hardware; it does not show whose. So
// each owner's device also checks who proposed the key, from what the terms
// give it, and signs only where one of these holds:
//
//   - the machine key in force proposed it: the routine change of a machine's
//     own key, where the machine in force signs the proposal
//     (machineProposalText) with the key the newest establishment event
//     lists for it;
//   - the approving owner's opening names it: a restore by the owners'
//     approval (theMachineKeyIsTheOpenings);
//   - an owner the log names asked for it: a replacement of a machine with no
//     backup, where the owner's signed request to the waiting machine names
//     that machine's key (replacementText).
//
// Anything else is refused with codeMachineKeyNotProposed, whatever the
// terms call the change: leaving the opening out of a restore's terms does
// not make it a routine change.

// codeMachineKeyNotProposed is the refusal of a rotation whose new machine key
// nobody with standing proposed, as far as the terms show.
const codeMachineKeyNotProposed = "machine_key_not_proposed"

// roleProposeMachineKey is the role of the machine's proposal of its own next
// key.
const roleProposeMachineKey = "propose_machine_key"

// machineProposalText is the machine's proposal, in the one form, that the
// owners' ceremony ceremony, from the establishment event from of identifier,
// name machineKey as the machine's next key.
func machineProposalText(identifier, from, ceremony, machineKey string) ([]byte, error) {
	return oneform.Text(map[string]string{"role": roleProposeMachineKey, "identifier": identifier,
		"from": from, "ceremony_id": ceremony, "machine_key": machineKey})
}

// theMachinesProposal is this machine's signature, with its key in force, over
// its proposal of machineKey in the routine change c makes, base64; "" in any
// other ceremony, or where this machine does not sign as the organisation.
func (s *CoreServer) theMachinesProposal(c *OwnerCeremony, identifier, machineKey string) string {
	if !c.NewMachineKey || c.Replacement != nil || c.Restore != nil || machineKey == "" {
		return ""
	}
	text, err := machineProposalText(identifier, c.From, c.ID, machineKey)
	if err != nil {
		return ""
	}
	seed, err := s.identitySigningSeed()
	if err != nil {
		return ""
	}
	defer clear(seed)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(seed), text))
}

// replacementGiven is a replacement as the terms give it: the owner's signed
// request to the waiting machine, and the key log that proves its key.
type replacementGiven struct {
	Organisation   string                   `json:"organisation"`
	ExchangeID     string                   `json:"exchange_id"`
	Challenge      string                   `json:"challenge"`
	Claimer        string                   `json:"claimer"`
	ClaimerKey     string                   `json:"claimer_key"`
	OwnerKEL       []map[string]interface{} `json:"owner_kel"`
	OwnerSignature string                   `json:"owner_signature"`
	ExpiresAt      string                   `json:"expires_at"`
	// The backup keys the request gives, which the owner's signature covers.
	BackupSealPublicKeysB64 []string `json:"backup_seal_public_keys_b64"`
	BackupSealOwnerBytesB64 []string `json:"backup_seal_owner_bytes_b64"`
}

// proposalsGiven is what the terms give a device to tell who proposed a new
// machine key.
type proposalsGiven struct {
	MachineProposal string
	RestoreOpening  *aRestoreOpening
	Replacement     *replacementGiven
}

// whyTheNewMachineKeyIsNotProposed is why this device does not sign for
// newKey, the machine key the rotation ev lists other than the one in force,
// and the refusal code, or "" where one of the three proposals holds. newest
// is the newest establishment event of the organisation's log (records) as
// this device verified it, from its place, ceremony the ceremony.
//
// The order is load-bearing: an opening of a restore, then an owner's request
// for a replacement, then the machine's own proposal, and only the first one
// present is checked. The terms come from the machine, so it can put any of
// the three in them. An opening or a request that is present must itself
// hold, and the machine's own proposal never stands in for it: that is what
// lets handleSignACeremonyRotation take the presence of either as an owner
// asking to set interactions aside before it is checked here. Checked in
// another order, or as "any one of the three holds", the machine's proposal
// beside an opening or a request nobody signed would be signed for at the
// place after the newest establishment event
// (TestRule10TheMachinesOwnNewKeySetsNothingAside).
func (s *CoreServer) whyTheNewMachineKeyIsNotProposed(given proposalsGiven, records []map[string]interface{}, ev, newest *keri.Event,
	from anEstablishmentEvent, ceremony, newKey string, offer *pairingBeginResponse) (string, string) {
	switch {
	case given.RestoreOpening != nil:
		if why := s.theMachineKeyIsTheOpenings(given.RestoreOpening, records, ev, from, ceremony, newKey, offer); why != "" {
			return why, codeNotTheApproversOpening
		}
		return "", ""
	case given.Replacement != nil:
		if why, code := s.theReplacementIsAnOwners(given.Replacement, records, ev, from, ceremony, newKey); why != "" {
			return why, code
		}
		return "", ""
	case given.MachineProposal != "":
		if why := theMachineInForceProposed(given.MachineProposal, ev, newest, from, ceremony, newKey); why != "" {
			return why, codeMachineKeyNotProposed
		}
		return "", ""
	}
	return "this rotation names a new key for the organisation's machine, and the terms carry no proposal of it: " +
		"not the machine in force's, not an approving owner's opening of a restore, and not an owner's request " +
		"for a replacement, so this device does not sign it", codeMachineKeyNotProposed
}

// theMachineInForceProposed is why sig is not the machine in force's proposal
// of newKey, or "": the key the newest establishment event lists first, the
// machine's by place, signed machineProposalText for this ceremony.
func theMachineInForceProposed(sig string, ev, newest *keri.Event, from anEstablishmentEvent, ceremony, newKey string) string {
	if newest == nil || len(newest.Keys) == 0 {
		return "the organisation's log lists no machine key in force to have proposed a new one"
	}
	pub, err := login.DecodeVerkey(newest.Keys[0])
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "the machine key in force cannot be read"
	}
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return "the machine's proposal cannot be read"
	}
	text, err := machineProposalText(ev.Identifier, from.SAID, ceremony, newKey)
	if err != nil {
		return err.Error()
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), text, raw) {
		return "the proposal of the new machine key is not signed by the machine key in force for this ceremony"
	}
	return ""
}

// theReplacementIsAnOwners is why rp is not an owner's request for a
// replacement naming newKey, or "": the claimer is an owner the log names, and
// its key log and signature prove it signed the request to the waiting
// machine whose key the rotation lists, for this ceremony, from the
// establishment event the rotation follows, with the backup keys the terms
// give, and it has not expired. The code is codeMachineKeyNotProposed, or
// reasonUpdateNeeded where the terms give no backup keys, as a machine from
// before they were in the signed text does.
func (s *CoreServer) theReplacementIsAnOwners(rp *replacementGiven, records []map[string]interface{}, ev *keri.Event,
	from anEstablishmentEvent, ceremony, newKey string) (string, string) {
	if rp.Organisation != ev.Identifier {
		return "the replacement asked for is of another organisation", codeMachineKeyNotProposed
	}
	if why := theRequestIsInItsBound(rp.ExpiresAt); why != "" {
		return why, codeMachineKeyNotProposed
	}
	_, kel, _, err := theLogOf(records)
	if err != nil {
		return err.Error(), codeMachineKeyNotProposed
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok || !slices.ContainsFunc(owners, func(o drivers.NamedOwner) bool { return o.AID == rp.Claimer }) {
		return rp.Claimer + " is not an owner the organisation's log names, so its request replaces nothing", codeMachineKeyNotProposed
	}
	if len(rp.OwnerKEL) > maxRestoreLogEvents {
		return fmt.Sprintf("the owner's key log is over %d events", maxRestoreLogEvents), codeMachineKeyNotProposed
	}
	if len(rp.BackupSealPublicKeysB64) == 0 {
		return "the machine that would take the lost one's place does not say which backup keys the owner who asked gave it. " +
			"Update the Identity Agent on that machine and ask it for the replacement again", reasonUpdateNeeded
	}
	text, err := replacementText(replacementSigned{ExchangeID: rp.ExchangeID, Challenge: rp.Challenge, Organisation: rp.Organisation,
		MachineKey: newKey, Ceremony: ceremony, From: from.SAID, ExpiresAt: rp.ExpiresAt,
		BackupSealPublicKeysB64: rp.BackupSealPublicKeysB64, BackupSealOwnerBytesB64: rp.BackupSealOwnerBytesB64})
	if err != nil {
		return err.Error(), codeMachineKeyNotProposed
	}
	if err := s.aKeyLogAndSignatureProveControl(rp.Claimer, rp.ClaimerKey, rp.OwnerKEL, rp.OwnerSignature, text); err != nil {
		return "the request for the replacement is not signed by the owner it names, for this machine key, " +
			"this ceremony, this place in the organisation's log and these backup keys: " + err.Error(), codeMachineKeyNotProposed
	}
	if err := s.theWitnessesDoNotRefuse(rp.Claimer, rp.OwnerKEL); err != nil {
		return "the owner who asked for the replacement: " + err.Error(), codeMachineKeyNotProposed
	}
	return "", ""
}
