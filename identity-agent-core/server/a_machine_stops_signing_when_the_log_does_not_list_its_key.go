package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// A machine stops signing as the organisation when the witnessed log's newest
// establishment event does not list its key (ADR-087 Amendment 6, rule 10).
//
// The owners can replace a machine, or hand the organisation over, by one
// rotation they sign without it. Nothing tells the old machine that this
// happened except the witnesses, which hold the rotation. So on the witnessing
// pass the machine reads the log its witnesses hold beyond its own, and where
// the owners' rotation there lists no key this machine makes as the key that
// signs for the organisation (with signing weight, alone), it stops signing
// as the organisation, and says so: what it signed after would be
// refused by every verifier, and while it went on signing it would look, to
// anybody who reads only its own copy of the log, as though it still ran the
// organisation.
//
// The stop is not for good. A machine stopped by mistake, or one the owners
// take back, signs again once the witnessed log lists a key it makes as the
// key that signs for the organisation: it takes
// the witnessed events into the log kept here and moves its record to that
// key. The mark lives with the identity's record
// (store.IdentityState.NoLongerListed), apart from HandedOver, which says the
// owners hold the keys for good and is never cleared.

// theMachineIsListedEvery is how often the witnessing pass reads the
// witnessed log for an establishment event this machine is not in. Each read
// asks every witness the log names.
const theMachineIsListedEvery = 10 * time.Minute

// errNoLongerListed is a request to sign as an organisation whose witnessed
// log no longer lists this machine's key. It is errKeyElsewhere, so every
// route answers it as it answers a key held on another device.
var errNoLongerListed = fmt.Errorf("%w: the organisation's witnessed log no longer lists this machine's key, "+
	"so its owners named another machine or none", errKeyElsewhere)

// listedCheck is when the pass last read the witnessed log for this.
var listedCheck struct {
	sync.Mutex
	at map[*CoreServer]time.Time
}

// checkTheMachineIsListedIfDue runs stopSigningWhereTheLogDoesNotListThisMachine
// at most once every theMachineIsListedEvery, from the witnessing pass.
func (s *CoreServer) checkTheMachineIsListedIfDue() {
	listedCheck.Lock()
	if listedCheck.at == nil {
		listedCheck.at = map[*CoreServer]time.Time{}
	}
	last, now := listedCheck.at[s], witnessNow()
	if !last.IsZero() && now.Sub(last) < theMachineIsListedEvery {
		listedCheck.Unlock()
		return
	}
	listedCheck.at[s] = now
	listedCheck.Unlock()
	if _, err := s.stopSigningWhereTheLogDoesNotListThisMachine(); err != nil {
		log.Printf("[witness] whether the witnessed log still lists this machine's key could not be read: %v", err)
	}
}

// stopSigningWhereTheLogDoesNotListThisMachine reads the log the identity's
// witnesses hold beyond the one kept here. Where its newest establishment
// event lists no key this machine makes, it marks the identity as no longer
// signed for here (store.IdentityState.NoLongerListed). Where that event lists
// a key this machine makes and the identity is marked, it takes the witnessed
// events in, moves the record to that key and clears the mark. It reports
// whether it stopped the machine now.
//
// What the witnesses hold is read as a restore reads it (readTheWitnessedLog):
// each copy verified, combined to the witness threshold, and a rival event at a
// place of the log kept here is duplicity, answered as an error and never as a
// reason to stop. The events beyond are verified once more after the log kept
// here, so only a rotation the owners signed to their threshold stops the
// machine or starts it again.
//
// The witnesses are asked beyond the newest establishment event kept here,
// not beyond the end of the log: the owners' rotation that replaces a lost or
// taken machine goes at the place after that event and supersedes any
// interactions after it (KERI's recovery rotation), including ones this
// machine signed itself.
func (s *CoreServer) stopSigningWhereTheLogDoesNotListThisMachine() (bool, error) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil || identity.HandedOver {
		return false, nil
	}
	// Only an organisation whose owners name its machine's key: a person's
	// device rotates its own identity, and no rotation replaces it unseen.
	if s.KeriDriver == nil {
		return false, nil
	}
	if kel, err := s.KeriDriver.GetKel(identity.AID); err != nil || kel == nil {
		return false, nil
	} else if _, ok := ownersWhoNameTheMachinesKey(kel.KEL); !ok {
		return false, nil
	}
	held, err := s.DataStore.GetEvents(identity.AID)
	if err != nil || len(held) == 0 {
		return false, err
	}
	read := s.witnessedBeyondFor
	if read == nil {
		read = s.witnessedBeyond
	}
	held, after := throughNewestEstablishment(held)
	beyond, err := read(identity.AID, held)
	if err != nil || len(beyond) == 0 {
		return false, err
	}
	newest := -1
	for i, rec := range beyond {
		if eventOf(rec).establishment() {
			newest = i
		}
	}
	if newest < 0 {
		return false, nil
	}

	raws, err := verifiedAfter(identity.AID, held, beyond)
	if err != nil {
		return false, err
	}

	raw := raws[len(held)+newest]
	var ev struct {
		S string   `json:"s"`
		D string   `json:"d"`
		K []string `json:"k"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return false, err
	}
	// Only the key that signs for the organisation counts: a key of this
	// machine's listed with no signing weight, or with too little to sign
	// alone, signs nothing for it, so it is not this machine listed.
	signer := drivers.SigningKeyOfRaw(raw)
	for _, k := range ev.K {
		if k != signer {
			continue
		}
		seed, gen, err := s.ownKeyOf(identity, k)
		if err != nil {
			continue
		}
		clear(seed)
		if identity.NoLongerListed == "" {
			return false, nil
		}
		return false, s.recoveryService().KeepAKeyChange(func() error {
			// It may have been put back while the witnesses were asked.
			if now, err := s.DataStore.GetIdentity(); err != nil || now == nil || now.AID != identity.AID {
				return err
			}
			return s.signAgainAt(identity, after, beyond, k, gen)
		})
	}
	if identity.NoLongerListed != "" {
		return false, nil
	}

	// The record was read before the witnesses were asked, and the owners
	// may have handed the keys over meanwhile: their hand-over rotation lists
	// none of this machine's keys either. The store refuses the mark on a
	// record handed over, in the write itself, so the hand-over stays the one
	// thing the record says.
	sn := eventOf(beyond[newest]).sn()
	if err := s.DataStore.SetNoLongerListed(identity.AID, ev.D); errors.Is(err, store.ErrHandedOverIsNotMarked) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("this machine could not stop signing as %s: %w", identity.AID, err)
	}
	s.eventSigners.Delete(identity.AID)
	log.Printf("[identity-agent-core] %s's witnessed log lists no key of this machine from event %d (%s), keys %v: "+
		"its owners named another machine or none, so this machine no longer signs as it", identity.AID, sn, ev.D, ev.K)
	return true, nil
}

// signAgainAt takes the witnessed events beyond the newest establishment
// event kept here into the log, each as published and signed, moves the
// identity's record to key, this machine's at generation gen, which the newest
// of them lists, and clears the mark that stopped it signing. Interactions
// kept here after that establishment event (after) that the witnessed events
// supersede are set aside first, never deleted (store.SetAsideEventsFrom).
func (s *CoreServer) signAgainAt(identity *store.IdentityState, after []store.EventRecord, beyond []map[string]interface{}, key string, gen int) error {
	held := 0 // how many of beyond the log kept here already holds
	for held < len(after) && held < len(beyond) &&
		witness.EventDigestOf(beyond[held]) == witness.EventDigestOf(ownLogForVerification(after[held : held+1])[0]) {
		held++
	}
	// Before anything is changed: a record that cannot be written leaves the
	// machine stopped with its log as it was, to be done again.
	for _, rec := range beyond[held:] {
		if err := s.recordWhatAnEventRevokes(identity.AID, []byte(eventOf(rec).raw)); err != nil {
			return err
		}
	}
	if held < len(after) {
		from := after[held].SequenceNumber
		if err := s.DataStore.SetAsideEventsFrom(identity.AID, from); err != nil {
			return fmt.Errorf("set aside the interactions the witnessed log supersedes from %d: %w", from, err)
		}
		defer s.logsShowed.forget()
	}
	for _, rec := range beyond {
		ev := eventOf(rec)
		sigs := drivers.RecordSignatures(rec)
		record := store.EventRecord{AID: identity.AID, SequenceNumber: ev.sn(), EventType: ev.T, EventJSON: ev.raw,
			RawBytesB64: base64.StdEncoding.EncodeToString([]byte(ev.raw)), Signatures: sigs}
		if len(sigs) > 0 {
			record.CesrSignature = sigs[0]
		}
		if ev.establishment() {
			record.PublicKey, record.NextKeyDigest = ev.signingKey(), ev.nextDigest()
			identity.PublicKey, identity.NextKeyDigest = record.PublicKey, record.NextKeyDigest
		}
		if err := s.DataStore.SaveEvent(record); err != nil {
			return fmt.Errorf("take in the witnessed event %d: %w", ev.sn(), err)
		}
		identity.EventCount = ev.sn() + 1
	}
	identity.KeyGeneration = gen
	if err := s.DataStore.SaveIdentity(*identity); err != nil {
		return fmt.Errorf("move %s's record to the key its witnessed log lists: %w", identity.AID, err)
	}
	if err := s.DataStore.SetNoLongerListed(identity.AID, ""); err != nil {
		return fmt.Errorf("this machine could not sign as %s again: %w", identity.AID, err)
	}
	if err := s.reloadIdentityIntoDriver(); err != nil {
		return fmt.Errorf("the key log taken in could not be loaded: %w", err)
	}
	s.eventSigners.Delete(identity.AID)
	log.Printf("[identity-agent-core] %s's witnessed log lists this machine's key %s again, so it signs as it again",
		identity.AID, key)
	return nil
}

// witnessedBeyond is the events the identity's witnesses hold beyond held, read
// as a restore reads them.
func (s *CoreServer) witnessedBeyond(aid string, held []store.EventRecord) ([]map[string]interface{}, error) {
	got, err := s.readTheWitnessedLog(aid, ownLogForVerification(held), witnessThresholdOfHeld(held), len(held))
	if err != nil || got == nil || got.noWitnesses {
		return nil, err
	}
	return got.beyond, nil
}

// witnessedBeyondForAdmission is witnessedBeyond where a witness holding
// nothing never counts (readTheWitnessedLogForAdmission): what a machine is
// admitted on.
func (s *CoreServer) witnessedBeyondForAdmission(aid string, held []store.EventRecord) ([]map[string]interface{}, error) {
	got, err := s.readTheWitnessedLogForAdmission(aid, ownLogForVerification(held), witnessThresholdOfHeld(held), len(held))
	if err != nil || got == nil || got.noWitnesses {
		return nil, err
	}
	return got.beyond, nil
}

// theMachineIsNoLongerListed is the digest of the witnessed event that no
// longer lists this machine's key, where the machine stopped for one. An
// identity handed over is not one: a record an earlier version marked
// during its hand-over still says only that it was handed over.
func (s *CoreServer) theMachineIsNoLongerListed() (string, bool) {
	identity, err := s.DataStore.GetIdentity()
	if err != nil || identity == nil || identity.NoLongerListed == "" || identity.HandedOver {
		return "", false
	}
	return identity.NoLongerListed, true
}

// throughNewestEstablishment splits held at its newest establishment event:
// the log up to and including it, and the interactions after it.
func throughNewestEstablishment(held []store.EventRecord) ([]store.EventRecord, []store.EventRecord) {
	for i := len(held) - 1; i >= 0; i-- {
		switch held[i].EventType {
		case "icp", "rot", "dip", "drt":
			return held[:i+1], held[i+1:]
		}
	}
	return held, nil
}
