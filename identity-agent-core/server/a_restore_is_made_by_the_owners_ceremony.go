package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/oneform"
	"identity-agent-core/recovery"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// An organisation whose owners must act together is restored by several
// owners' approvals (ADR-029 Amendment 12, ADR-087 Amendment 6, rule 9). The
// restore imports the archive as any restore by approval does. At the
// rotation step, the restored machine does not make the recovery rotation: it
// names the new key it will be known by (its restored seed's next
// generation) and the ceremony that will make it, and waits. The approving
// owner's device checks that key's attestation and signs a statement naming
// the restore, the establishment event the rotation follows, the ceremony and
// the attested key (the opening). Only with that statement does the machine
// open the ordinary owners' ceremony, under that ceremony's name, inviting
// every owner the log names. Owners accept and sign through the ceremony
// routes, each owner who reveals a key binding it as in any ceremony; owners
// who take no part are carried; the machine signs last. Every owner's device
// checks the machine key the rotation names against the opening, signed by an
// owner the log names, and not against the machine's word.
//
// The restore waits for the ceremony within its own bound, and a restore that
// ends without it, refused, expired or abandoned, abandons the ceremony.

// restoreRoleOpenCeremony is the role of the approving owner's opening.
const restoreRoleOpenCeremony = "open_restore_ceremony"

// aRestoreOpening is the approving owner's opening of the owners' ceremony a
// restore's recovery rotation is made by: the statement in the one form
// (restoreOpeningText), the owner identity's signatures over it, and that
// identity's key log, which proves the signing key.
type aRestoreOpening struct {
	Text       string                   `json:"text"`
	Signatures []string                 `json:"signatures"`
	OwnerKEL   []map[string]interface{} `json:"owner_kel"`
}

// whatARestoreOpens is what an opening names.
type whatARestoreOpens struct {
	ExchangeID, Identifier, From, Ceremony, MachineKey, MachineOffer, OwnerAID string
	// ExpiresAt is when the opening stops counting, RFC 3339 in UTC: the
	// restore's own bound (restoreReceiptsWait) after the approving owner's
	// device made it. Past it, no machine opens the ceremony on it and no
	// owner's device signs a rotation for it.
	ExpiresAt string
}

// restoreOpeningText is the opening in the one form. machine_offer is the
// attested offer of the new machine key, as JSON, exactly as the machine
// answered it.
func restoreOpeningText(o whatARestoreOpens) ([]byte, error) {
	return oneform.Text(map[string]string{
		"ceremony_id": o.Ceremony, "exchange_id": o.ExchangeID, "from": o.From, "identifier": o.Identifier,
		"machine_key": o.MachineKey, "machine_offer": o.MachineOffer, "owner_aid": o.OwnerAID,
		"expires_at": o.ExpiresAt, "role": restoreRoleOpenCeremony,
	})
}

// readRestoreOpening reads an opening's statement, refusing one not in the
// one form, with another role, or with a field it does not name.
func readRestoreOpening(text string) (whatARestoreOpens, error) {
	var fields map[string]string
	if err := json.Unmarshal([]byte(text), &fields); err != nil {
		return whatARestoreOpens{}, fmt.Errorf("the opening is not an object of strings: %w", err)
	}
	o := whatARestoreOpens{ExchangeID: fields["exchange_id"], Identifier: fields["identifier"], From: fields["from"],
		Ceremony: fields["ceremony_id"], MachineKey: fields["machine_key"], MachineOffer: fields["machine_offer"],
		OwnerAID: fields["owner_aid"], ExpiresAt: fields["expires_at"]}
	again, err := restoreOpeningText(o)
	if err != nil || string(again) != text || fields["role"] != restoreRoleOpenCeremony {
		return whatARestoreOpens{}, fmt.Errorf("the opening is not in the one form, or carries a field it does not name")
	}
	return o, nil
}

// theOpeningIsInItsBound is why an opening that expires at expiresAt no
// longer counts, or "": it has passed, or it claims a life longer than the
// restore's own bound (with a few minutes for clocks that differ).
func theOpeningIsInItsBound(expiresAt string) string {
	at, err := time.Parse(time.RFC3339, expiresAt)
	if err != nil {
		return "the opening does not say when it expires"
	}
	now := ceremonyNow()
	if !now.Before(at) {
		return "the opening expired at " + expiresAt + ", with the restore it opened"
	}
	if at.After(now.Add(restoreReceiptsWait.get() + restoreOpeningClockSkew)) {
		return "the opening claims to count for longer than the restore it opens may wait"
	}
	return ""
}

// restoreOpeningClockSkew is how far apart the clocks of the approving
// owner's device and the party checking its opening may be.
const restoreOpeningClockSkew = 5 * time.Minute

// theOpeningIsAnOwners is why the opening o is not one this party may rely
// on, or "": it names exactly want, is signed by the owner identity it names,
// whose key log proves the signing key, and that identity's witnesses hold
// no other log. owners are the owners the organisation's log names: the one
// who signed must be one of them.
func (s *CoreServer) theOpeningIsAnOwners(o *aRestoreOpening, owners []drivers.NamedOwner, want whatARestoreOpens) string {
	if o == nil {
		return "no owner's opening of this restore came with it"
	}
	got, err := readRestoreOpening(o.Text)
	if err != nil {
		return err.Error()
	}
	if want.OwnerAID == "" {
		want.OwnerAID = got.OwnerAID
	}
	if why := theOpeningIsInItsBound(got.ExpiresAt); why != "" {
		return why
	}
	want.ExpiresAt = got.ExpiresAt
	if got != want {
		return "the opening names another restore, event, ceremony, owner or machine key than this one"
	}
	if !slices.ContainsFunc(owners, func(n drivers.NamedOwner) bool { return n.AID == got.OwnerAID }) {
		return got.OwnerAID + " is not an owner the organisation's log names, so its opening restores nothing"
	}
	if len(o.OwnerKEL) > maxRestoreLogEvents {
		return fmt.Sprintf("the owner's key log is over %d events", maxRestoreLogEvents)
	}
	if err := verifyOwnerSignatures(got.OwnerAID, o.OwnerKEL, []byte(o.Text), o.Signatures); err != nil {
		return "the opening is not signed by the owner it names: " + err.Error()
	}
	if c := s.askTheWitnesses(got.OwnerAID, o.OwnerKEL); c.Designated > 0 {
		if c.Contradicted {
			return "a witness of the owner identity holds another log: " + c.Why
		}
		if !c.Corroborated() {
			return fmt.Sprintf("the owner identity's witnesses do not hold its log yet: %d of %d", c.Held, c.Required)
		}
	}
	return ""
}

// --- the restored machine ---

// theRestoresCeremonyAwaited is the wait of a restore whose approving owner
// does not meet the owners' threshold alone: the ceremony it will open, the
// establishment event the rotation follows, and the machine's new key. A pass
// after the first names the ceremony the first named.
func theRestoresCeremonyAwaited(with recovery.RotateWith, from, machineKey string) error {
	ceremony := genInviteToken()
	if h := with.Held; h != nil && h.Ceremony != "" && h.From == from && h.MachineKey == machineKey {
		ceremony = h.Ceremony
	}
	return &recovery.ErrAwaitingOwners{AwaitingOwners: recovery.AwaitingOwners{
		Ceremony: ceremony, From: from, MachineKey: machineKey}}
}

// restoreCeremonyAnswerText is the machine's answer to the approving owner's
// device asking what the restore waits for, where it waits for the owners'
// ceremony: the ceremony, the event it follows, the new machine key and its
// attestation (machineOffer, as JSON), in the one form.
func restoreCeremonyAnswerText(held *recovery.AwaitingOwners, machineOffer, exchangeID, nonce string) ([]byte, error) {
	return oneform.Text(map[string]string{"ceremony_id": held.Ceremony, "from": held.From,
		"machine_key": held.MachineKey, "machine_offer": machineOffer,
		"exchange_id": exchangeID, "nonce": nonce, "role": restoreRoleRotation})
}

// openTheRestoresCeremony opens the owners' ceremony the restore id waits
// for, once opening is the approving owner's and names exactly what the
// machine holds; or answers the ceremony already opened under that name.
func (s *CoreServer) openTheRestoresCeremony(r *http.Request, id string, held *recovery.AwaitingOwners, opening *aRestoreOpening) (*OwnerCeremony, *restoreRefusal, int) {
	approval, err := s.theApprovalOfTheRestore(recovery.SessionIDFor(id))
	if err != nil {
		return nil, restoreRefusalOf(err), http.StatusConflict
	}
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil {
		return nil, refusedAs("interrupted", "this machine holds no identity to open a ceremony for"), http.StatusConflict
	}
	owners, newest, err := s.theOrganisationsOwnersNow(identity.AID)
	if err != nil {
		return nil, refusedAs(codeNotAnOwner, "%v", err), http.StatusConflict
	}
	from, _ := newest["d"].(string)
	if from != held.From {
		return nil, refusedAs("log_not_as_approved", "the organisation's log moved since the restore named its ceremony"), http.StatusConflict
	}
	seed, err := s.restoreStatusKey(id)
	if err != nil {
		return nil, refusedAs("interrupted", "%v", err), http.StatusServiceUnavailable
	}
	offer, err := theRestoresNewKeyOfferFor(held.MachineKey, seed)
	clear(seed)
	if err != nil {
		return nil, refusedAs("interrupted", "%v", err), http.StatusInternalServerError
	}
	want := whatARestoreOpens{ExchangeID: id, Identifier: identity.AID, From: from, Ceremony: held.Ceremony,
		MachineKey: held.MachineKey, MachineOffer: offer, OwnerAID: approval.OwnerAID}
	if why := s.theOpeningIsAnOwners(opening, owners, want); why != "" {
		return nil, refusedAs(codeNotTheApproversOpening, "%s", why), http.StatusForbidden
	}

	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	current, _ := s.loadCeremony()
	if current != nil && current.ID == held.Ceremony {
		return current, nil, http.StatusOK
	}
	if current != nil && (current.Status == ceremonyCollecting || current.Status == ceremonySigning) {
		return nil, refusedAs("ceremony_under_way", "another ceremony is under way on this machine"), http.StatusConflict
	}
	priorNt := rawJSON(newest["nt"])
	threshold, err := theOwnersThresholdInForce(priorNt, len(owners))
	if err != nil {
		return nil, refusedAs(codeNotAnOwner, "%v", err), http.StatusConflict
	}
	c := &OwnerCeremony{ID: held.Ceremony, Threshold: threshold, NewMachineKey: true, From: from,
		PriorNextThreshold: priorNt, Status: ceremonyCollecting, StartedAt: time.Now().UTC(),
		Restore: &aRestoresCeremony{ExchangeID: id, Opening: *opening}}
	for j, o := range owners {
		name := "the owner " + o.AID
		token, url, ierr := s.mintOwnerInvite(r, name, identity.AID, c.ID)
		if refusedForARecovery(ierr) {
			return nil, refusedAs(recovery.CodeAnotherRecoveryIsUnderWay, "%v", ierr), http.StatusConflict
		}
		if ierr != nil {
			return nil, refusedAs("interrupted", "%v", ierr), http.StatusInternalServerError
		}
		c.Invited = append(c.Invited, CeremonyInvitee{Name: name, Token: token, InviteURL: url,
			Existing: true, OwnerAID: o.AID, Place: j, Committed: o.Next})
	}
	if err := s.saveCeremony(c); err != nil {
		return nil, refusedAs("interrupted", "%v", err), http.StatusInternalServerError
	}
	return c, nil, http.StatusOK
}

// codeNotTheApproversOpening refuses an opening that is not the approving
// owner's, or names anything but what the restore holds.
const codeNotTheApproversOpening = "not_the_approvers_opening"

// aRestoresCeremony is what an owners' ceremony a restore opened holds: the
// restore it finishes, and the approving owner's opening, which every owner's
// device checks the new machine key against.
type aRestoresCeremony struct {
	ExchangeID string          `json:"exchange_id"`
	Opening    aRestoreOpening `json:"opening"`
}

// theOpeningsOffer is the attested offer of the new machine key the opening
// of c names.
func theOpeningsOffer(c *OwnerCeremony) *pairingBeginResponse {
	o, err := readRestoreOpening(c.Restore.Opening.Text)
	if err != nil {
		return nil
	}
	var offer pairingBeginResponse
	if json.Unmarshal([]byte(o.MachineOffer), &offer) != nil {
		return nil
	}
	return &offer
}

// abandonTheRestoresCeremony abandons the owners' ceremony a restore opened,
// where it is still under way: the restore it was to finish has ended.
func (s *CoreServer) abandonTheRestoresCeremony(why string) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, err := s.loadCeremony()
	if err != nil || c == nil || c.Restore == nil || (c.Status != ceremonyCollecting && c.Status != ceremonySigning) {
		return
	}
	c.Status, c.Detail = ceremonyAbandoned, why
	if err := s.saveCeremony(c); err != nil {
		log.Printf("[restore] the ceremony the restore opened could not be marked abandoned: %v", err)
	}
}

// abandonTheRestoreAndItsCeremony abandons the restore session sessionID
// (recovery.Service.Abandon) and the owners' ceremony it opened, as one step
// under the ceremony's lock: a signature that would complete the ceremony's
// rotation takes the same lock, so none completes while the restore is put
// back, and none can complete after. The ceremony is written abandoned before
// anything is put back, so a machine that stops part way never finds a
// ceremony still open for a restore that is gone; where the restore then
// refuses the abandon, the ceremony is written back as it was, so a refused
// abandon changes nothing. Where the ceremony's rotation is already made, the
// restore goes live and is not abandoned: it answers why.
func (s *CoreServer) abandonTheRestoreAndItsCeremony(sessionID string) (string, error) {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	c, err := s.loadCeremony()
	ours := err == nil && c != nil && c.Restore != nil && recovery.SessionIDFor(c.Restore.ExchangeID) == sessionID
	if ours && c.Status == ceremonyApplied {
		return "the owners' rotation of this restore is already made, so the restore goes live and is not abandoned", nil
	}
	open := ours && (c.Status == ceremonyCollecting || c.Status == ceremonySigning)
	if open {
		ended := *c
		ended.Status, ended.Detail = ceremonyAbandoned, "the restore it was to finish was abandoned"
		if err := s.saveCeremony(&ended); err != nil {
			return "the owners' ceremony of this restore could not be marked abandoned, so the restore was not: " + err.Error(), nil
		}
	}
	err = s.recoveryService().Abandon(sessionID)
	if err != nil && open {
		if werr := s.saveCeremony(c); werr != nil {
			log.Printf("[restore] an abandon was refused and the restore's owners' ceremony could not be written back as it was: %v", werr)
		}
	}
	return "", err
}

// --- the approving owner's device ---

// openTheRestoresCeremonyAsTheApprover signs, as the approving owner, the
// opening of the ceremony the machine answered in fields, once the new
// machine key is attested by the machine this device approved and the
// ceremony follows the newest establishment event the witnesses hold; and
// answers the ceremony the machine opened, with an invitation per owner.
func (s *CoreServer) openTheRestoresCeremonyAsTheApprover(approved *store.RestoreApproval, fields map[string]string) (*OwnerCeremony, error) {
	var offer pairingBeginResponse
	if fields["machine_offer"] == "" || json.Unmarshal([]byte(fields["machine_offer"]), &offer) != nil {
		return nil, fmt.Errorf("the machine did not send its attestation of the new key it names, so this device will not open the ceremony")
	}
	if offer.PublicKey != fields["machine_key"] {
		return nil, fmt.Errorf("the attestation the machine sent is of another key than the one it names")
	}
	if err := s.theRestoresNewKeyIsAttestedAs(approved, &offer); err != nil {
		return nil, err
	}
	start, err := s.whereTheIdentityStarted(approved.IdentityAID)
	if err != nil {
		return nil, err
	}
	witnessed, err := s.readTheWitnessedLog(approved.IdentityAID, start, 1, len(start))
	if err != nil {
		return nil, witnessedLogRefusal(err)
	}
	_, kel, newest, err := theLogOf(append(start, witnessed.beyond...))
	if err != nil {
		return nil, err
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok || newest.SAID != fields["from"] {
		return nil, fmt.Errorf("the ceremony the machine names does not follow the newest establishment event the witnesses hold")
	}
	if _, err := anOwnerWhoRestoresAlone(newest, owners, approved.OwnerAID); err == nil {
		return nil, fmt.Errorf("this owner meets the owners' threshold alone, so the restore is not made by a ceremony")
	}
	owner, err := s.ownerIdentityOf(approved.IdentityAID)
	if err != nil || owner.AID != approved.OwnerAID {
		return nil, fmt.Errorf("this device holds no owner identity of %s", approved.IdentityAID)
	}
	text, err := restoreOpeningText(whatARestoreOpens{ExchangeID: approved.ExchangeID, Identifier: approved.IdentityAID,
		From: newest.SAID, Ceremony: fields["ceremony_id"], MachineKey: fields["machine_key"],
		MachineOffer: fields["machine_offer"], OwnerAID: owner.AID,
		ExpiresAt: ceremonyNow().Add(restoreReceiptsWait.get()).UTC().Format(time.RFC3339)})
	if err != nil {
		return nil, err
	}
	sig, err := s.signIndexedAsOwnerIdentity(owner, text)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]any{"opening": aRestoreOpening{Text: string(text), Signatures: []string{sig},
		OwnerKEL: s.ownerRecords(owner.AID)}})
	resp, err := restoreHTTP.Post(approved.MachineURL+"/api/restore/exchanges/"+approved.ExchangeID+"/rotation-signature",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, maxRestoreRequest))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the machine did not open the ceremony: %d %s", resp.StatusCode, answer)
	}
	var out struct {
		Ceremony *OwnerCeremony `json:"ceremony"`
	}
	if json.Unmarshal(answer, &out) != nil || out.Ceremony == nil || out.Ceremony.ID != fields["ceremony_id"] {
		return nil, fmt.Errorf("the machine did not answer the ceremony this device opened")
	}
	return out.Ceremony, nil
}

// theInvitationsOf is what the approving owner's device shows of the
// ceremony a restore opened: each owner's invitation, to be handed to that
// owner.
func theInvitationsOf(c *OwnerCeremony) []map[string]string {
	out := make([]map[string]string, 0, len(c.Invited))
	for _, inv := range c.Invited {
		out = append(out, map[string]string{"owner_aid": inv.OwnerAID, "name": inv.Name, "invite_url": inv.InviteURL})
	}
	return out
}

// --- every owner's device in the ceremony ---

// theMachineKeyIsTheOpenings is why an owner's device does not sign the
// rotation ev of the ceremony a restore opened, or "": the new machine key
// it names, and the attestation the terms gave, are the ones the approving
// owner's opening names, for this organisation, this establishment event and
// this ceremony, signed by an owner the organisation's log (records) names.
func (s *CoreServer) theMachineKeyIsTheOpenings(o *aRestoreOpening, records []map[string]interface{}, ev *keri.Event,
	from anEstablishmentEvent, ceremonyID, newKey string, offer *pairingBeginResponse) string {
	_, kel, _, err := theLogOf(records)
	if err != nil {
		return err.Error()
	}
	owners, ok := ownersWhoNameTheMachinesKey(kel)
	if !ok {
		return "the organisation's log names no owners who name its keys"
	}
	got, err := readRestoreOpening(o.Text)
	if err != nil {
		return err.Error()
	}
	if offer == nil || newKey == "" {
		return "the rotation names no new machine key, and the opening names one"
	}
	given, _ := json.Marshal(offer)
	var named pairingBeginResponse
	if json.Unmarshal([]byte(got.MachineOffer), &named) != nil {
		return "the opening's attestation cannot be read"
	}
	again, _ := json.Marshal(named)
	if !bytes.Equal(given, again) {
		return "the attestation the terms gave is not the one the approving owner's opening names"
	}
	want := whatARestoreOpens{ExchangeID: got.ExchangeID, Identifier: ev.Identifier, From: from.SAID,
		Ceremony: ceremonyID, MachineKey: newKey, MachineOffer: got.MachineOffer}
	return s.theOpeningIsAnOwners(o, owners, want)
}

// theRestoresNewKeyOfferFor is this machine's hardware vouching for
// machineKey, beside the key the restore's offer was attested with
// (statusKey's public half), as JSON.
func theRestoresNewKeyOfferFor(machineKey string, statusKey []byte) (string, error) {
	pub := base64.StdEncoding.EncodeToString(publicHalf(statusKey))
	offer := pairingBeginResponse{PublicKey: machineKey, BackupSigningKey: pub}
	offer.Attestation = attestTheseKeys(offer.PublicKey, offer.BackupSigningKey)
	raw, err := json.Marshal(offer)
	return string(raw), err
}

// restoreOpeningTerms is the opening the ceremony terms carry, or nil.
func restoreOpeningTerms(c *OwnerCeremony) *aRestoreOpening {
	if c.Restore == nil {
		return nil
	}
	return &c.Restore.Opening
}
