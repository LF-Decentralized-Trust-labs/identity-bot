package server

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/witness"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// An owner's own device signs an ownership ceremony's rotation with the owner
// key it derives for the owner identity the organisation's log names
// (ADR-030 Amendment 5). That key never leaves this Identity Agent, so the front end that shows
// the person the rotation asks this Identity Agent to make the signature.
//
// What this will sign is narrow on purpose: only for an invite this Identity
// Agent redeemed into a ceremony as an owner identity it holds, only a rotation
// of that organisation's identity that follows its witnessed log and keeps the
// rules (whatRule6Refuses), and only with the owner key of the generation the
// log committed to, which the rotation reveals. It is not a way to sign
// anything else with that key.
func (s *CoreServer) mountCeremonySigningRoutes(r chi.Router) {
	r.Post("/api/redeemed-invites/ceremony-signature", s.handleSignACeremonyRotation)
	r.Post("/api/redeemed-invites/ceremony-incoming-owners", s.handleCheckTheOwnersBroughtIn)
}

// handleCheckTheOwnersBroughtIn tells the front end, before its person
// agrees, what this device makes of each owner a ceremony's terms bring in:
// the name their binding statement carries, once its signature is checked
// against their identity's key log, and the comparison code the person
// compares with the code that owner's phone shows. An owner whose statement
// does not hold, or binds their keys to another organisation, is answered
// with why, and no name. Signing checks every one again
// (handleSignACeremonyRotation), with the place in the organisation's log.
func (s *CoreServer) handleCheckTheOwnersBroughtIn(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InviteToken string            `json:"invite_token"`
		Added       []anIncomingOwner `json:"added"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, maxKeyEventBody)).Decode(&body) != nil || body.InviteToken == "" {
		http.Error(w, "invite_token and added required", http.StatusBadRequest)
		return
	}
	if len(body.Added) > mostOwnersARotationIsCheckedFor {
		http.Error(w, fmt.Sprintf("%d owners brought in is more than this device checks", len(body.Added)), http.StatusConflict)
		return
	}
	in, ok := s.recallRedeemedInvite(body.InviteToken)
	if !ok || !in.ceremony {
		http.Error(w, "this Identity Agent has not accepted that invitation into an ownership ceremony, or it was too long ago", http.StatusNotFound)
		return
	}
	type checked struct {
		AID     string `json:"aid"`
		Name    string `json:"name"`
		Code    string `json:"code"`
		Refused string `json:"refused,omitempty"`
	}
	out := make([]checked, 0, len(body.Added))
	for _, a := range body.Added {
		c := checked{AID: a.AID}
		st, why := s.whatAnIdentitySigned(a.AID, a.anOwnersBinding)
		switch {
		case why != "":
			c.Refused = why
		case st.Organisation != in.siteAID:
			c.Refused = fmt.Sprintf("%s bound their keys to another organisation", a.AID)
		case st.Ceremony != in.ceremonyID:
			c.Refused = fmt.Sprintf("%s bound their keys in another ceremony than the one this device's invitation names", a.AID)
		default:
			c.Name, c.Code = st.Name, theComparisonCode([]byte(a.Statement))
		}
		out = append(out, c)
	}
	writeJSON(w, map[string]any{"owners": out})
}

func (s *CoreServer) handleSignACeremonyRotation(w http.ResponseWriter, r *http.Request) {
	var body struct {
		InviteToken string `json:"invite_token"`
		// Generation is kept for the front ends that still send it: a
		// ceremony is one rotation, so it is always 0.
		Generation int    `json:"generation"`
		RawB64     string `json:"raw_b64"`
		// Threshold and Removed are what the person agreed to on this device:
		// how many owners must act next, and who the change leaves out.
		Threshold int      `json:"threshold"`
		Removed   []string `json:"removed"`
		// Added is every owner the person agreed to bring in, each with the
		// proof the terms gave that the keys listed for them are their own
		// identity's (theIncomingOwnersProved). A rotation that brings in
		// anybody else, or lists other keys for them, is not signed.
		Added []anIncomingOwner `json:"added"`
		// Revealed is, for every other owner named now whose key the
		// rotation reveals, the statement the terms gave binding that key and
		// their new pair, signed by that key (theRevealingOwnersProved). A
		// rotation that lists any of them with a key or pair their statement
		// does not name, or that reveals one with no statement, is not signed.
		Revealed []aRevealingOwner `json:"revealed"`
		// MachineOffer is the attested offer of the new machine key the
		// rotation names, as the terms gave it: the waiting machine's in a
		// replacement (rule 12), the machine's own next key in a routine
		// change. A rotation that names a machine key other than the one in
		// force is signed only with it, and only where its attestation
		// vouches for the key the rotation lists first.
		MachineOffer *pairingBeginResponse `json:"machine_offer"`
		// RestoreOpening is the approving owner's opening, as the terms gave
		// it, where a restore opened the ceremony. The new machine key is
		// then signed for only as that opening names it, never on the
		// machine's word alone (theMachineKeyIsTheOpenings).
		RestoreOpening *aRestoreOpening `json:"restore_opening"`
		// MachineProposal is the machine in force's signed proposal of its
		// own next key, and Replacement an owner's signed request for a
		// replacement, as the terms gave them. A new machine key is signed
		// for only where one of these, or RestoreOpening, proposes it
		// (whyTheNewMachineKeyIsNotProposed).
		MachineProposal string            `json:"machine_proposal"`
		Replacement     *replacementGiven `json:"replacement"`
		// AbandonEarlier is the person's confirmation that a different
		// rotation this device signed from the same establishment event was
		// never finished and is abandoned (an_owners_device_signs_one_
		// rotation_from_each_establishment_event.go). It is honoured only
		// past that rotation's bound and with enough of the organisation's
		// witnesses holding no rotation after the event.
		AbandonEarlier bool `json:"abandon_earlier"`
	}
	if json.NewDecoder(io.LimitReader(r.Body, maxKeyEventBody)).Decode(&body) != nil || body.InviteToken == "" || body.RawB64 == "" {
		http.Error(w, "invite_token, raw_b64 and threshold required", http.StatusBadRequest)
		return
	}
	if body.Generation != 0 {
		http.Error(w, "an ownership change is one rotation, signed with the owner key the organisation's log committed to", http.StatusBadRequest)
		return
	}
	in, ok := s.recallRedeemedInvite(body.InviteToken)
	if !ok || !in.ceremony {
		http.Error(w, "this Identity Agent has not accepted that invitation into an ownership ceremony, or it was too long ago", http.StatusNotFound)
		return
	}
	// THE OWNER IDENTITY THE ORGANISATION'S LOG NAMES SIGNS, AND NO OTHER
	// (ADR-030 Amendment 5). An invitation accepted as anything else, before this
	// device knew which identity the log names, is not signed for.
	if in.redeemer == "" {
		http.Error(w, "this invitation was not accepted as an owner identity this device holds, so it signs nothing for it; accept the invitation again", http.StatusConflict)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(body.RawB64)
	if err != nil {
		http.Error(w, "raw_b64 is not base64", http.StatusBadRequest)
		return
	}
	// An owner key signs a key event only here, and only an establishment
	// event of the organisation that invited this device (the key derivation
	// contract, purpose 7). An ownership change is a rotation.
	ev, err := keri.ParseEvent(raw)
	if err != nil || ev.Ilk != "rot" || ev.Identifier != in.siteAID {
		http.Error(w, "that is not a rotation of the organisation that invited this Identity Agent", http.StatusBadRequest)
		return
	}
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		http.Error(w, "this device has no root seed to sign with", http.StatusInternalServerError)
		return
	}
	defer zero(root)

	// WHERE THE ROTATION GOES IN THE ORGANISATION'S LOG IS NOT TAKEN ON ITS
	// WORD (ADR-061 section 9), AND NEITHER IS WHAT IT DOES (rule 6). A signer
	// outside the core takes the place it signs at from the key state it has
	// verified itself: an organisation's Identity Agent that hid an
	// establishment event, or showed a different history to each owner, would
	// otherwise get its owners' signatures on a rotation that forks its log.
	//
	// What this device signed from each establishment event of the
	// organisation's log is kept in its store, across every invitation,
	// replacement and restore (whatThisDeviceSignedAt):
	//   - the rotation this owner already signed is signed again (an answer
	//     lost on the way back), with the key and place it was signed with
	//     then;
	//   - anything else must follow the end of the organisation's log as this
	//     device reads it from the organisation and checks it with the
	//     witnesses the log names, or be a rotation at the place after its
	//     newest establishment event that supersedes the interactions after
	//     it (a replacement or a restore only, below), and must keep the
	//     rules against the log it follows (whatRule6Refuses);
	//   - a different rotation from the newest establishment event of that
	//     log, at either place, is refused where this device already signed
	//     one from it, whatever the organisation says and whichever request
	//     asks: that is a second history. Only where the person confirms the
	//     earlier one is abandoned, that one is past its bound, and enough of
	//     the witnesses the log names hold no rotation after the event, is
	//     the earlier one recorded as abandoned and this one signed;
	//   - a rotation recorded as abandoned is never signed again.
	//
	// The organisation's log is read with nothing held, so a slow or
	// unanswering organisation holds up nothing else on this device; the place
	// is decided again, in one transaction with the record, before the
	// signature is made (keepTheRotationSigned).
	place, at, from, err := s.whatThisDeviceSignedAt(in.redeemer, ev)
	abandoning := false
	switch {
	case err != nil:
		http.Error(w, "this device could not read what it has signed for this organisation, so it will not sign: "+
			"a signature it cannot remember is one it could be asked to contradict", http.StatusInternalServerError)
		return
	case place == placeTaken:
		http.Error(w, anotherEventSignedThere(ev, from), http.StatusConflict)
		return
	case place != placeSignedAlready:
		records, _, superseded, why, code := s.theOrganisationsLogAsFollowed(in, ev)
		if why != "" {
			http.Error(w, why, code)
			return
		}
		// Each owner brought in bound their keys to this organisation, at the
		// newest establishment event of its log as this device verified it:
		// the one this rotation meets the next threshold of.
		_, kel, newest, err := theLogOf(records)
		if err != nil {
			http.Error(w, fmt.Sprintf("the organisation's key history cannot be read (%v), so this device will not sign a change to it", err), http.StatusConflict)
			return
		}
		// An owner the log names now agreed to own the organisation, by the
		// rule its invite is answered by.
		if err := s.aNamedOwnerAgreed(in.redeemer, ev.Identifier, records, kel); errors.Is(err, errNeverAgreedToOwn) {
			http.Error(w, "This organisation names you as an owner, and nothing shows that you agreed to own it, so this device will not sign.", http.StatusConflict)
			return
		} else if errors.Is(err, errAgreementNotRead) {
			http.Error(w, "Whether you agreed to own this organisation could not be read from the witnesses of your own key log, so this device will not sign now. Try again later.", http.StatusConflict)
			return
		} else if err != nil {
			http.Error(w, "this device could not read whether you agreed to own this organisation, so it will not sign: "+err.Error(), http.StatusConflict)
			return
		}
		from = establishmentOf(newest)
		// Abandoning an earlier rotation is decided by the witnesses, by the
		// one rule every route uses. Whether there is a different rotation to
		// abandon, and whether it is past its bound, the store decides when
		// it records this one (keepTheRotationSigned).
		if body.AbandonEarlier {
			switch another, err := s.anotherSignedFrom(ev, from); {
			case err != nil:
				http.Error(w, "this device could not read what it has signed for this organisation, so it will not sign: "+
					"a signature it cannot remember is one it could be asked to contradict", http.StatusInternalServerError)
				return
			case another:
				if why, code := s.noLaterEstablishmentWitnessed(ev.Identifier, records, from); why != "" {
					http.Error(w, why, code)
					return
				}
			}
		}
		abandoning = body.AbandonEarlier
		bound := aBindingPlace{Organisation: ev.Identifier, PriorSAID: newest.SAID, PriorSN: newest.SN, Ceremony: in.ceremonyID}
		added, refused := s.theIncomingOwnersProved(body.Added, bound)
		if refused != "" {
			http.Error(w, refused, http.StatusConflict)
			return
		}
		at, refused = whatRule6Refuses(root, in.redeemer, records, raw, ev,
			ceremonyAgreed{Threshold: body.Threshold, Removed: body.Removed, Added: added})
		if refused == aHandOverIsNotSignedYet {
			w.Header().Set("Refusal-Code", refusedAsAHandOverNotSignedYet)
		}
		if refused != "" {
			http.Error(w, refused, http.StatusConflict)
			return
		}
		// Every other owner named now whose key it reveals bound the key and
		// pair it lists for them, with that key.
		revealed, refused := theRevealingOwnersProved(body.Revealed, bound)
		if refused == "" {
			refused = theRevealingOwnersUnbound(kel, raw, in.redeemer, revealed)
		}
		if refused != "" {
			w.Header().Set("Refusal-Code", refusedAsARevealingOwnerUnbound)
			http.Error(w, refused, http.StatusConflict)
			return
		}
		// Owners brought in sign before the owners named now: only then does
		// a device whose owner is named now add its signature.
		if refused := theIncomingOwnersSigned(raw, ev, body.Added, added, in.redeemer); refused != "" {
			http.Error(w, refused, http.StatusConflict)
			return
		}
		newKey, err := theNewMachineKeyIn(records, raw)
		if err != nil {
			http.Error(w, "which key the rotation names for the machine cannot be read: "+err.Error(), http.StatusConflict)
			return
		}
		// Superseding the interactions after the newest establishment event
		// is what a replacement or a restore is for, where the machine that
		// signed them is gone or not trusted: a new machine key proposed by
		// an owner's request for a replacement or an approving owner's
		// opening of a restore, each checked below. A change that keeps the
		// machine's key in force, or changes it on the machine in force's
		// own proposal, goes only at the end of the witnessed log, so it
		// never sets aside what that same machine anchored, a revocation
		// say, with nothing the person agreed to saying so.
		//
		// That an opening or a request is present is enough here only
		// because of the order whyTheNewMachineKeyIsNotProposed checks
		// in: one that is present is the one checked, and the machine's
		// own proposal is never read beside it. That order is
		// load-bearing: see the comment there before changing either.
		byAnOwner := newKey != "" && (body.RestoreOpening != nil || body.Replacement != nil)
		if superseded > 0 && !byAnOwner {
			w.Header().Set("Refusal-Code", refusedAsInteractionsSupersededByTheSameMachine)
			http.Error(w, fmt.Sprintf("that rotation sets aside the %d interaction(s) after the organisation's newest establishment event, "+
				"and neither an owner's request for a replacement nor an opening of a restore proposes it: only those set interactions aside, "+
				"so this device signs this change only at the end of the organisation's key history", superseded), http.StatusConflict)
			return
		}
		if newKey != "" && body.MachineOffer == nil {
			http.Error(w, "this rotation names a new key for the organisation's machine, and no attestation of that key (machine_offer) "+
				"came with it, so this device does not know the key is held in sealed hardware and will not sign", http.StatusConflict)
			return
		}
		if body.MachineOffer != nil {
			if why, code := s.theNewMachineKeyIsAttested(body.MachineOffer, ev); why != "" {
				http.Error(w, why, code)
				return
			}
		}
		if newKey != "" {
			given := proposalsGiven{MachineProposal: body.MachineProposal, RestoreOpening: body.RestoreOpening,
				Replacement: body.Replacement}
			if why, code := s.whyTheNewMachineKeyIsNotProposed(given, records, ev, newest, from, in.ceremonyID, newKey, body.MachineOffer); why != "" {
				w.Header().Set("Refusal-Code", code)
				http.Error(w, why, http.StatusConflict)
				return
			}
		}
	}
	if at, err = s.keepTheRotationSigned(in.redeemer, ev, from, at, abandoning); err != nil {
		switch {
		case errors.Is(err, store.ErrAnotherRotationSignedThere):
			refuseAsAnotherRotationSigned(w, ev, from)
			return
		case errors.Is(err, store.ErrTheEarlierRotationIsTooRecent):
			http.Error(w, theEarlierRotationIsTooRecent(), http.StatusConflict)
			return
		case errors.Is(err, store.ErrTheRotationWasAbandoned):
			http.Error(w, theRotationWasAbandoned, http.StatusConflict)
			return
		}
		http.Error(w, "this device could not record what it is about to sign, so it did not sign it", http.StatusInternalServerError)
		return
	}
	key, err := ownerKeyAt(root, in.redeemer, at.Generation)
	if err != nil {
		http.Error(w, "the key could not be derived", http.StatusInternalServerError)
		return
	}
	defer zero(key)
	if !slices.Contains(ev.Keys, iacrypto.VerkeyQB64(key.Public().(ed25519.PublicKey))) {
		http.Error(w, "that rotation does not reveal the owner key this device signed this place with", http.StatusConflict)
		return
	}
	writeJSON(w, map[string]any{
		"signature_b64": base64.StdEncoding.EncodeToString(ed25519.Sign(key, raw)),
		// Where the signature goes, as this device read it from the
		// organisation's verified log: the front end indexes it there.
		"generation": at.Generation, "index": at.Index, "ondex": at.Ondex, "current_only": at.CurrentOnly,
	})
}

// Where a rotation goes, as what this device already signed decides it.
const (
	placeSignedAlready = iota // this very event: sign it again
	placeTaken                // another event was signed there: refuse
	placeNeedsTheLog          // only the organisation's log can say
)

// refusedAsInteractionsSupersededByTheSameMachine is the Refusal-Code header
// of a refusal to sign a rotation that sets aside the interactions after the
// newest establishment event while keeping the machine's key in force, or
// changing it on the machine in force's own proposal.
const refusedAsInteractionsSupersededByTheSameMachine = "interactions_set_aside_by_the_same_machine"

// refusedAsAnotherRotationSigned is the Refusal-Code header of a refusal
// where this device already signed a different rotation from the same
// establishment event, so a front end can offer its person to confirm that
// the earlier one is abandoned and ask again with abandon_earlier.
const refusedAsAnotherRotationSigned = "another_rotation_signed_from_this_event"

// refuseAsAnotherRotationSigned answers that this device already signed a
// different rotation from the establishment event from, and how the person
// may abandon it.
func refuseAsAnotherRotationSigned(w http.ResponseWriter, ev *keri.Event, from anEstablishmentEvent) {
	w.Header().Set("Refusal-Code", refusedAsAnotherRotationSigned)
	http.Error(w, anotherEventSignedThere(ev, from)+". "+anEarlierRotationMayBeAbandoned(), http.StatusConflict)
}

// anEarlierRotationMayBeAbandoned says when the person may abandon a
// rotation this device signed for a different one.
func anEarlierRotationMayBeAbandoned() string {
	return fmt.Sprintf("If that rotation was never finished, its person may confirm on this device that it is abandoned once %s "+
		"have passed since this device signed it, and while the organisation's witnesses hold no rotation after that event",
		anEarlierRotationIsAbandonedAfter.get())
}

// theEarlierRotationIsTooRecent is the refusal to abandon a rotation still
// within its bound.
func theEarlierRotationIsTooRecent() string {
	return fmt.Sprintf("the rotation this device signed earlier from the same establishment event was signed less than %s ago, "+
		"so it may still be finished and is not abandoned yet", anEarlierRotationIsAbandonedAfter.get())
}

// theRotationWasAbandoned is the refusal of a rotation this device recorded
// as abandoned.
const theRotationWasAbandoned = "this device recorded that rotation as abandoned when its person confirmed a different one " +
	"from the same establishment event, and does not sign it again"

// anotherEventSignedThere is the refusal of ev where this device already
// signed a different rotation from the establishment event from, or, with
// from unknown, where an earlier build recorded a different event at ev's
// place.
func anotherEventSignedThere(ev *keri.Event, from anEstablishmentEvent) string {
	if from.SAID == "" {
		return fmt.Sprintf("this device already signed a different event at place %d of the organisation's key history; "+
			"signing this one too would give the organisation two histories", ev.SN)
	}
	return fmt.Sprintf("this device already signed a different rotation from the establishment event at place %d of the "+
		"organisation's key history; signing this one too would give the organisation two histories", from.SN)
}

// followsTheOrganisationsLog reports why [ev] does not follow the end of the
// inviting organisation's key history, or its newest establishment event as
// a recovery rotation, with the status to answer, or "" with the log it
// follows when it does. The history is read from the organisation's own address, its
// signatures checked here, and its end checked with the witnesses it names:
// the organisation could show a shortened log, and only a party that saw its
// events as they happened can say it is the whole one (witness.Corroborate).
func (s *CoreServer) followsTheOrganisationsLog(in redeemedInvite, ev *keri.Event) ([]map[string]interface{}, string, int) {
	records, _, why, code := s.theOrganisationsLogAndItsWitnesses(in, ev)
	return records, why, code
}

// theOrganisationsLogAndItsWitnesses reads and places as followsTheOrganisationsLog
// does, and answers what the witnesses said, nil where the log names none.
func (s *CoreServer) theOrganisationsLogAndItsWitnesses(in redeemedInvite, ev *keri.Event) ([]map[string]interface{}, *witness.Corroboration, string, int) {
	records, corroboration, _, why, code := s.theOrganisationsLogAsFollowed(in, ev)
	return records, corroboration, why, code
}

// theOrganisationsLogAsFollowed is theOrganisationsLogAndItsWitnesses, and
// how many interactions of the log ev supersedes: none where it follows the
// end of the log.
func (s *CoreServer) theOrganisationsLogAsFollowed(in redeemedInvite, ev *keri.Event) ([]map[string]interface{}, *witness.Corroboration, int, string, int) {
	var corroboration *witness.Corroboration
	if in.siteOOBI == "" {
		return nil, nil, 0, "this invitation did not say where the organisation's key history is, so where this change goes cannot be checked", http.StatusConflict
	}
	// The address came with the invitation, so it is read as any address a
	// scanned code chose is (siteClient).
	records, err := fetchKELWith(siteClient(15*time.Second, in.siteOOBI), in.siteOOBI)
	if err != nil || len(records) == 0 {
		return nil, nil, 0, "the organisation's key history could not be read, so where this change goes could not be checked; try again shortly", http.StatusServiceUnavailable
	}
	msgs, err := drivers.SignedMessagesFromRecords(records)
	if err != nil {
		return nil, nil, 0, fmt.Sprintf("the organisation's key history does not prove itself (%v), so this device will not sign a change to it", err), http.StatusConflict
	}
	// key log not taken in: read for the one rotation being signed, and put to the log's own witnesses below.
	verified, err := drivers.VerifiedLogOf(in.siteAID, msgs)
	if err != nil {
		return nil, nil, 0, fmt.Sprintf("the organisation's key history does not check out (%v), so this device will not sign a change to it", err), http.StatusConflict
	}
	tip := verified.State()
	if keys := tip.Witnesses(); len(keys) > 0 {
		// Each witness is found by its key in this Identity Agent's own registry,
		// never by an address the organisation gave, as askTheWitnesses does.
		c := witness.CorroborateThrough(nil, witness.FindableWitnesses(), in.siteAID, records, keys)
		corroboration = &c
		if c.Contradicted {
			return nil, nil, 0, "the organisation's witnesses do not hold the history it showed this device: " + c.Why, http.StatusConflict
		}
		// The event is placed where as many witnesses as the log's witness
		// threshold hold the whole history it showed, receipted to that
		// threshold, and one honest witness that holds more, or a different
		// event, or a signed rival, refuses it (Contradicted). Several
		// witnesses lying together while every honest one is out of reach is
		// what duplicity detection is for.
		if !c.Corroborated() {
			return nil, nil, 0, fmt.Sprintf("none of the organisation's witnesses could confirm its key history yet (%d named, %d answered, %d behind, %d could not be asked), "+
				"so where this change goes could not be checked; try again shortly", c.Designated, c.Asked, c.Behind, c.Failed), http.StatusServiceUnavailable
		}
	} else {
		// An identity that never named witnesses has nobody else to ask: its own
		// verified history is all there is, as ADR-061 section 9 allows. One
		// whose history named witnesses and now names none is refused: an
		// organisation holds its own keys, so it can write a branch that cuts
		// every witness and show its owners that instead of the history its
		// witnesses hold.
		for sn := uint64(0); sn < tip.SN(); sn++ {
			if st := verified.StateAt(sn); st != nil && len(st.Witnesses()) > 0 {
				return nil, nil, 0, "the organisation's key history names no witnesses now but did before, so nobody can confirm it is the history " +
					"its witnesses hold, and this device will not sign a change to it", http.StatusConflict
			}
		}
		log.Printf("[ceremony] %s names no witnesses; its own key history, checked here, places this change", in.siteAID)
	}
	if followed := theLogARotationFollows(verified, records, ev); followed != nil {
		return followed, corroboration, len(records) - len(followed), "", 0
	}
	return nil, nil, 0, fmt.Sprintf("this change does not follow the end of the organisation's key history, nor its newest establishment event "+
		"(it goes at place %d after %s; the history ends at place %d with %s, and its newest establishment event is at place %d), "+
		"so signing it could give the organisation a second history", ev.SN, ev.PriorSAID, tip.SN(), tip.Digest(), tip.LastEstablishment()), http.StatusConflict
}

// theLogARotationFollows is the part of records, the verified log, that ev
// follows, or nil where it follows none an owner may sign after.
//
// It follows the end of the log, or, as a rotation, the newest establishment
// event: A ROTATION MAY SUPERSEDE THE INTERACTIONS AFTER THE NEWEST
// ESTABLISHMENT EVENT, AND NOTHING ELSE (KERI's recovery rotation). This is how
// the owners take back an organisation whose machine was lost or taken and
// signed interactions meanwhile: their rotation goes at the place after the
// establishment event they hold the keys of, and every interaction after it
// is set aside. It never goes below an establishment event, which would be a
// second history of the keys themselves. The rules are then judged against
// the log the rotation follows, without the interactions it supersedes.
func theLogARotationFollows(verified *keri.SignedKELResult, records []map[string]interface{}, ev *keri.Event) []map[string]interface{} {
	tip := verified.State()
	if ev.SN == tip.SN()+1 && ev.PriorSAID == tip.Digest() {
		return records
	}
	est := tip.LastEstablishment()
	if ev.Ilk != "rot" || est >= tip.SN() || ev.SN != est+1 {
		return nil
	}
	if st := verified.StateAt(est); st == nil || ev.PriorSAID != st.Digest() {
		return nil
	}
	return recordsThrough(records, est)
}

// recordsThrough is records up to and including the event at place sn, or
// nil where records do not hold it at its place.
func recordsThrough(records []map[string]interface{}, sn uint64) []map[string]interface{} {
	if sn >= uint64(len(records)) || eventOf(records[sn]).sn() != int(sn) {
		return nil
	}
	return records[:sn+1]
}

// ceremonyInvitesFile is where invitations into an ownership ceremony are kept,
// beside the other things this Identity Agent keeps for itself.
const ceremonyInvitesFile = "redeemed_ceremony_invites.json"

type keptCeremonyInvite struct {
	Base     string    `json:"base"`
	SiteAID  string    `json:"site_aid"`
	SiteOOBI string    `json:"site_oobi"`
	At       time.Time `json:"at"`
	// Redeemer is the owner identity this device accepted the invitation as:
	// the one the organisation's log names, or one minted for a person
	// brought in. Its owner keys sign the rotation.
	Redeemer string `json:"redeemer,omitempty"`
	// CeremonyID names the ceremony the invitation named.
	CeremonyID string `json:"ceremony_id,omitempty"`
	// Signed is what an earlier build recorded here: the event this device
	// signed at each place, by sequence number, for this invitation alone.
	// What a device signs is now kept in its store across every invitation
	// (whatThisDeviceSignedAt); an entry an earlier build wrote is
	// still read, as a place taken, until the invitation is out of time.
	Signed map[string]string `json:"signed,omitempty"`
}

// keptCeremonyInvites is the file as written: the entries, and a tag over them
// made with a key derived from this device's root seed. A file is only as
// private as the folder it is in, and what it holds decides which identity this
// device reveals a key for, so a write to that folder by anything else must not
// be believed: it cannot make the tag.
type keptCeremonyInvites struct {
	Invites json.RawMessage `json:"invites"`
	TagB64  string          `json:"tag_b64"`
}

var ceremonyInvitesMu sync.Mutex

// ceremonyInvitesTag is the tag over the entries' exact bytes.
func (s *CoreServer) ceremonyInvitesTag(invites []byte) ([]byte, error) {
	root, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return nil, err
	}
	key, err := backup.DeriveCeremonyInvitesTagKey(root)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(invites)
	return m.Sum(nil), nil
}

// keepCeremonyInvite writes [in] to disk under its code. What is held is the
// code that lets this phone's Identity Agent sign for that one ceremony, which
// is why entries are dropped when their time is up, and why the file carries a
// tag. A file whose tag does not hold reads as empty, so it is replaced by one
// holding only this entry: its entries were never to be believed, and are not
// carried over.
func (s *CoreServer) keepCeremonyInvite(token string, in redeemedInvite) error {
	ceremonyInvitesMu.Lock()
	defer ceremonyInvitesMu.Unlock()
	kept := s.readCeremonyInvites()
	k := kept[token]
	k.Base, k.SiteAID, k.SiteOOBI, k.At = in.base, in.siteAID, in.siteOOBI, time.Now().UTC()
	k.Redeemer = in.redeemer
	k.CeremonyID = in.ceremonyID
	kept[token] = k
	return s.writeCeremonyInvites(kept)
}

// writeCeremonyInvites replaces what is on disk with [kept], tagged. Callers
// hold ceremonyInvitesMu.
func (s *CoreServer) writeCeremonyInvites(kept map[string]keptCeremonyInvite) error {
	inner, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	tag, err := s.ceremonyInvitesTag(inner)
	if err != nil {
		return err
	}
	b, err := json.Marshal(keptCeremonyInvites{Invites: inner, TagB64: base64.StdEncoding.EncodeToString(tag)})
	if err != nil {
		return err
	}
	path := filepath.Join(s.DataDir, ceremonyInvitesFile)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readCeremonyInvites is what is on disk, tagged as this device wrote it, and
// not yet out of time. A file whose tag does not hold, or that has none, or
// that cannot be checked because the root seed cannot be read, holds nothing:
// the ceremonies in it are not signed for, and the person is asked again.
//
// The tag says this device wrote the file; it does not say this is the newest
// file it wrote. An older copy put back holds a valid tag. What this device
// signed at each place is not kept here but in its store
// (whatThisDeviceSignedAt), so an older copy of this file changes nothing
// about which event a place holds.
// Callers hold ceremonyInvitesMu.
func (s *CoreServer) readCeremonyInvites() map[string]keptCeremonyInvite {
	none := map[string]keptCeremonyInvite{}
	b, err := os.ReadFile(filepath.Join(s.DataDir, ceremonyInvitesFile))
	if err != nil {
		return none
	}
	var file keptCeremonyInvites
	if json.Unmarshal(b, &file) != nil || len(file.Invites) == 0 {
		return none
	}
	got, err := base64.StdEncoding.DecodeString(file.TagB64)
	if err != nil {
		return none
	}
	want, err := s.ceremonyInvitesTag(file.Invites)
	if err != nil || !hmac.Equal(got, want) {
		return none
	}
	kept := map[string]keptCeremonyInvite{}
	if json.Unmarshal(file.Invites, &kept) != nil {
		return none
	}
	for t, k := range kept {
		if time.Since(k.At) > redeemedCeremonyMemory {
			delete(kept, t)
		}
	}
	return kept
}

// recallRedeemedInvite is the invite this Identity Agent redeemed under [token]: from
// memory, or, for an ownership ceremony, from disk after a restart.
func (s *CoreServer) recallRedeemedInvite(token string) (redeemedInvite, bool) {
	if in, ok := s.redeemedInvites.recall(token); ok {
		return in, true
	}
	ceremonyInvitesMu.Lock()
	k, ok := s.readCeremonyInvites()[token]
	ceremonyInvitesMu.Unlock()
	if !ok {
		return redeemedInvite{}, false
	}
	in := redeemedInvite{base: k.Base, siteAID: k.SiteAID, siteOOBI: k.SiteOOBI, ceremony: true, at: k.At,
		redeemer: k.Redeemer, ceremonyID: k.CeremonyID}
	s.redeemedInvites.remember(token, in)
	return in, true
}

// theNewMachineKeyIsAttested is why this device does not sign a rotation that
// names offer's key as the organisation's machine key, with the status to
// answer, or "": a replacement's waiting machine, or the machine's own next
// key in a routine change.
//
// WHAT THIS PROVES, AND WHAT IT DOES NOT. The key the rotation lists first is
// the machine's to name: no seed this device holds makes it, so nothing
// here can derive it. What is checked is the machine's own attestation, the
// check a founding makes before anything is anchored (checkTheOffersReport):
// sealed hardware, running code this device accepts, vouches for exactly this
// key and the backup signing key beside it. That says the key is held inside
// such a machine; it does not say which one. Which machine is the one the
// owners meant rests on the claim code its screen showed, or the code issued
// when it was set up, and on the owners agreeing to its offer. The machine
// then proves it holds the key by signing the rotation at its place, which
// the rotation needs to be made at all. The owners prove their part with the
// keys their log committed to: each side proves its own part.
func (s *CoreServer) theNewMachineKeyIsAttested(offer *pairingBeginResponse, ev *keri.Event) (string, int) {
	if len(ev.Keys) == 0 || ev.Keys[0] != offer.PublicKey {
		return "that rotation does not list the key the new machine offered as the machine's key, so it is not the replacement agreed", http.StatusConflict
	}
	_, _, err := checkTheOffersReport(offer, s.acceptableMeasurement, s.verifySNPChain)
	switch {
	case errors.Is(err, secureenclave.ErrChainUnavailable):
		return "whether the new machine's proof is genuine could not be checked yet: " + err.Error(), http.StatusServiceUnavailable
	case err != nil:
		return "the new machine did not prove what it is, so this device will not name its key as the organisation's: " + err.Error(), http.StatusConflict
	}
	return "", 0
}

// theNewMachineKeyIn is the machine key the rotation raw lists where it is not
// the one the newest establishment event of followed, the log it follows,
// lists: a new key for the organisation's machine. "" where the rotation
// lists the same key, or none (a hand-over).
func theNewMachineKeyIn(followed []map[string]interface{}, raw []byte) (string, error) {
	_, kel, _, err := theLogOf(followed)
	if err != nil {
		return "", err
	}
	var fields map[string]interface{}
	if err := json.Unmarshal(raw, &fields); err != nil {
		return "", err
	}
	listed, err := theMachineKeyListedIn(fields)
	if err != nil || listed == "" {
		return "", err
	}
	inForce, err := theMachineKeyListedIn(newestEstablishmentOf(kel))
	if err != nil || listed == inForce {
		return "", err
	}
	return listed, nil
}

// theMachineKeyListedIn is the machine key an establishment event of an
// organisation lists: the key before its owners' keys, or "" where it lists
// only its owners' keys.
func theMachineKeyListedIn(fields map[string]interface{}) (string, error) {
	owners, _, err := drivers.OwnerSetFromEvent(fields)
	if err != nil {
		return "", err
	}
	if k := eventStrings(fields["k"]); len(k) == len(owners)+1 {
		return k[0], nil
	}
	return "", nil
}
