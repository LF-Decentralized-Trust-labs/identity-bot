package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// An owner's device signs at most one rotation of an organisation from each
// establishment event of the organisation's key history (ADR-087 Amendment 6,
// rule 6). A rotation meets the next threshold of the newest establishment
// event of the log it follows, and can follow it at two places: after the end
// of the log, or straight after the event, superseding the interactions after
// it. So the record is keyed by that establishment event, and the place is
// kept as data. Every route that signs one asks here and records here before
// the signature exists: an invitation into an ownership change, a replacement
// of the organisation's machine (which asks through an invitation too), and a
// restore the owner approved (signTheRestoresRotation). Re-signing the very
// rotation already signed is allowed, with the key and place it was signed
// with then: an answer lost on the way back is asked for again.
//
// The record is in the device's store (store.KeepTheRotationSignedAt), so it
// holds across restarts and across requests; a restore of this device's own
// database from a backup keeps the rows on both sides.
//
// The record is not a lock for ever. The organisation's machine may never add
// its own signature to a rotation this device signed, and the organisation's
// log then stays at that establishment event. So a different rotation from
// the same establishment event is signed when all three hold: every rotation
// this device signed from it was signed more than
// anEarlierRotationIsAbandonedAfter ago; the witnesses the organisation's log
// names hold no establishment event after it (the caller reads the log from
// them, never on the machine's word, and asks enough of them that one which
// receipted any later rotation is among them: noLaterEstablishmentWitnessed,
// the one rule both routes use); and the person confirms on
// this device that the earlier one is abandoned (abandon_earlier). The
// earlier one is then recorded as abandoned, in the same transaction as the
// new one, and is never signed again.
//
// Abandoning frees this device only. The signature it gave the earlier
// rotation is not withdrawn, so a machine that kept that rotation back can
// still publish it, and the witnesses keep whichever of the two they see
// first. Either way the owners rotate again from it: every rotation this
// device signs from an establishment event commits its owner to the keys of
// the generation after the one that event committed to, worked out from the
// log alone (ownerGenerationIn), so the next keys of each rotation it signed
// from the event are its own, and it signs the next rotation from whichever
// of them the log holds.

// anEarlierRotationIsAbandonedAfter is how long after this device signed a
// rotation from an establishment event the person may abandon it for a
// different one: the 24 hours a restore by approval and a replacement wait
// for their signatures. An ordinary ceremony has no bound of its own, so the
// person's confirmation is asked as well. The bound is the device's own: a
// machine that kept the rotation back is not held to it, and can still
// publish it later.
var anEarlierRotationIsAbandonedAfter = settingOf(24 * time.Hour)

// anEstablishmentEvent names the newest establishment event of the log a
// rotation follows.
type anEstablishmentEvent struct {
	SN   uint64
	SAID string
}

func establishmentOf(ev *keri.Event) anEstablishmentEvent {
	return anEstablishmentEvent{SN: ev.SN, SAID: ev.SAID}
}

// whatThisDeviceSignedAt is what this device already signed of ev:
// placeSignedAlready with how owner signed ev and the establishment event it
// followed, placeTaken where an earlier
// build recorded a different event at ev's place, or placeNeedsTheLog, since
// only the organisation's log names the establishment event ev follows
// (anotherSignedFrom).
func (s *CoreServer) whatThisDeviceSignedAt(owner string, ev *keri.Event) (int, anOwnersSignaturePlace, anEstablishmentEvent, error) {
	none, from := anOwnersSignaturePlace{}, anEstablishmentEvent{}
	if s.DataStore == nil {
		return 0, none, from, fmt.Errorf("this Identity Agent has no store")
	}
	if s.anEarlierBuildSignedAnotherAt(ev) {
		return placeTaken, none, from, nil
	}
	signed, err := s.DataStore.RotationSigned(ev.Identifier, ev.SAID, owner)
	switch {
	case err != nil:
		return 0, none, from, err
	case signed != nil:
		return placeSignedAlready, placeOfARecord(*signed), anEstablishmentEvent{SN: signed.EstSN, SAID: signed.EstDigest}, nil
	}
	return placeNeedsTheLog, none, from, nil
}

// anotherSignedFrom is whether any owner identity on this device signed a
// rotation other than ev from the establishment event est.
func (s *CoreServer) anotherSignedFrom(ev *keri.Event, est anEstablishmentEvent) (bool, error) {
	if s.DataStore == nil {
		return false, fmt.Errorf("this Identity Agent has no store")
	}
	return s.DataStore.AnotherRotationSignedFrom(ev.Identifier, est.SAID, ev.SAID)
}

// keepTheRotationSigned records, on disk, that owner signs ev, a rotation
// from the establishment event est, with the key and at the place at, unless
// a different rotation from est is recorded (store.ErrAnotherRotationSignedThere),
// and answers how owner signs ev: at, or how it signed ev before. With
// abandonEarlier, the person's confirmation, the different rotations recorded
// from est are recorded as abandoned instead, where each was signed more than
// anEarlierRotationIsAbandonedAfter ago (store.ErrTheEarlierRotationIsTooRecent
// otherwise). The caller has checked with the witnesses that est is still the
// newest establishment event of the organisation's log. A rotation recorded
// as abandoned is refused (store.ErrTheRotationWasAbandoned).
func (s *CoreServer) keepTheRotationSigned(owner string, ev *keri.Event, est anEstablishmentEvent, at anOwnersSignaturePlace, abandonEarlier bool) (anOwnersSignaturePlace, error) {
	if s.DataStore == nil {
		return at, fmt.Errorf("this Identity Agent has no store")
	}
	if s.anEarlierBuildSignedAnotherAt(ev) {
		return at, store.ErrAnotherRotationSignedThere
	}
	r := store.AnOwnersRotationSignature{
		OrganisationAID: ev.Identifier, EstSN: est.SN, EstDigest: est.SAID, SN: ev.SN, PriorDigest: ev.PriorSAID,
		Digest: ev.SAID, OwnerAID: owner,
		Generation: at.Generation, Index: at.Index, Ondex: at.Ondex, CurrentOnly: at.CurrentOnly}
	var kept store.AnOwnersRotationSignature
	var err error
	if abandonEarlier {
		kept, err = s.DataStore.KeepTheRotationSignedAbandoningTheEarlier(r, time.Now().Add(-anEarlierRotationIsAbandonedAfter.get()))
	} else {
		kept, err = s.DataStore.KeepTheRotationSignedAt(r)
	}
	if err != nil {
		return at, err
	}
	return placeOfARecord(kept), nil
}

func placeOfARecord(r store.AnOwnersRotationSignature) anOwnersSignaturePlace {
	return anOwnersSignaturePlace{Generation: r.Generation, Index: r.Index, Ondex: r.Ondex, CurrentOnly: r.CurrentOnly}
}

// anEarlierBuildSignedAnotherAt is whether an invitation still kept from an
// earlier build, which recorded what it signed with each invitation alone,
// holds a different event at ev's sequence number of the same organisation.
func (s *CoreServer) anEarlierBuildSignedAnotherAt(ev *keri.Event) bool {
	ceremonyInvitesMu.Lock()
	kept := s.readCeremonyInvites()
	ceremonyInvitesMu.Unlock()
	sn := strconv.FormatUint(ev.SN, 10)
	for _, k := range kept {
		if signed, ok := k.Signed[sn]; ok && k.SiteAID == ev.Identifier && signed != ev.SAID {
			return true
		}
	}
	return false
}

// noLaterEstablishmentWitnessed is why the witnesses the log records names
// do not show that no establishment event after est is in force, with the
// status to answer, or "" where they show it. It decides abandoning on every
// route that abandons, by one rule: of n witnesses with a threshold of t,
// n-t+1 must answer, each with a copy of the log that proves itself and holds no
// establishment event after est, confirming now that its newest event is one
// the copy holds, est or later (witness.WitnessCopy.Fresh), so that at least one of any t that
// receipted a later rotation is among them. Interactions after est count for
// nothing either way. A copy holding a later establishment event refuses it
// outright, confirmed or not. A validly signed second event at a place of the
// log is refused before this is asked, where each route reads the witnessed
// log (theOrganisationsLogAndItsWitnesses, readTheWitnessedLog). A log that
// names no witnesses shows nothing: only its machine speaks for it, so
// nothing from it is abandoned.
func (s *CoreServer) noLaterEstablishmentWitnessed(aid string, records []map[string]interface{}, est anEstablishmentEvent) (string, int) {
	keys := witness.WitnessKeysInForce(records)
	if len(keys) == 0 {
		return "the organisation's key history names no witnesses, so nobody but its machine can say that no rotation " +
			"after its establishment event is in force, and the earlier rotation is not abandoned", http.StatusConflict
	}
	t := 1
	for i := len(records) - 1; i >= 0; i-- {
		ev := eventOf(records[i])
		if !ev.establishment() {
			continue
		}
		var body map[string]interface{}
		if json.Unmarshal([]byte(ev.raw), &body) == nil {
			if n := thresholdOf(body["bt"]); n >= 1 {
				t = n
			}
		}
		break
	}
	need := len(keys) - t + 1
	if need < 1 {
		need = 1
	}
	held := 0
	for _, c := range witness.ReadWitnessCopies(nil, witness.FindableWitnesses(), aid, records, keys) {
		if c.Unlocated || c.Err != "" {
			continue
		}
		copied, _ := verifiedCopy(aid, c.Log)
		itsAnswerNow := c.Fresh && c.State.SN >= int(est.SN) && witness.ServesWhatItStates(c.State, copied)
		reaches := false
		for _, rec := range copied {
			ev := eventOf(rec)
			switch {
			case ev.sn() == int(est.SN) && witness.EventDigestOf(rec) == est.SAID:
				reaches = true
			case ev.sn() > int(est.SN) && ev.establishment():
				return "a witness of the organisation holds an establishment event after the one the earlier rotation follows, " +
					"so that one is in force and the earlier rotation is not abandoned", http.StatusConflict
			}
		}
		if reaches && itsAnswerNow {
			held++
		}
	}
	if held < need {
		return fmt.Sprintf("too few of the organisation's witnesses answered holding its key history to show that no rotation after "+
			"the establishment event is in force (%d of the %d needed, of %d named), so the earlier one is not abandoned; "+
			"try again when more of them answer", held, need, len(keys)), http.StatusServiceUnavailable
	}
	return "", 0
}
