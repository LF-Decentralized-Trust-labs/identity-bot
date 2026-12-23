package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"identity-agent-core/store"
	"identity-agent-core/witness"
)

// What a contact can do for others is kept only on the contact's own word.
//
// An introduction (an OOBI's answer) carries the contact's key log and, beside
// it, statements the log does not cover: the key the contact witnesses with,
// the backend it runs on and which kind of entity it is. The log proves
// itself. The rest needs a proof of its own.
//
// So the key log is checked and kept first, and then the address proves, to a
// challenge made now, that it holds the keys that log has in force (ADR-062, "an
// address also shows it holds the keys"). Only then is what it said about the
// contact taken as the contact's. Until then the witness key and the backend are
// unknown, and the kind is a word that is shown and decides nothing.

// whatItPublished is what an address said, beside its key log, of the identity it
// introduced.
type whatItPublished struct {
	AID, BackendType, WitnessKey, EntityType string
}

// recordWhatAContactPublished keeps p, read at oobi through client together
// with the key log records, where the address shows it holds the keys of the
// identity p names. Without that it keeps neither the witness key nor the
// backend, and a contact is still a contact with neither known. The kind alone
// is then kept to be shown (keepAKindToShow).
func (s *CoreServer) recordWhatAContactPublished(client *http.Client, oobi string, p whatItPublished, records []map[string]interface{}) {
	if s.WitnessService == nil || p.AID == "" {
		return
	}
	if err := s.keepWhatAContactProves(client, oobi, p, records); err != nil {
		log.Printf("[contacts] the witness key and backend of %s are not taken from %s: %v", p.AID, oobi, err)
		s.keepAKindToShow(p)
	}
}

// keepWhatAContactProves keeps p where the address proves it, and is nil where
// that is done or p says nothing new.
//
// The log is kept before anything is asked. What is already held and said again
// is left as it is, with nothing asked.
func (s *CoreServer) keepWhatAContactProves(client *http.Client, oobi string, p whatItPublished, records []map[string]interface{}) error {
	if s.KeriDriver == nil || len(records) == 0 {
		return errors.New("there is no key log to check, or nothing to check it with")
	}
	if err := s.keepAContactsLog(p.AID, records); err != nil {
		return err
	}
	if isNew, err := s.saysSomethingNew(p); err != nil || !isNew {
		return err
	}
	at, err := whereAnIdentityIsServed(oobi, p.AID)
	if err != nil {
		return err
	}
	if err := addressProvesTheKey(client, at, p.AID, records); err != nil {
		return fmt.Errorf("that address did not show it holds the contact's keys: %w", err)
	}

	// The proof took time, and is of the keys in records. It counts only while
	// that is still the log held.
	s.contactSaysMu.Lock()
	defer s.contactSaysMu.Unlock()
	if held, err := s.DataStore.GetContactKEL(p.AID); err != nil || held == nil || !held.KelVerified || !theSameLog(held.KEL, records) {
		return errors.New("the key log held changed while the address was asked for a proof")
	}
	before, err := s.WitnessService.ContactMetaFor(p.AID)
	if err != nil {
		return fmt.Errorf("what is held of it cannot be read: %w", err)
	}
	s.WitnessService.RecordContactCapability(p.AID, p.BackendType, p.WitnessKey, p.EntityType)

	// A contact is considered as a witness when the owner accepts it. That came
	// to nothing where its witness key was not known by then, as its answer is
	// checked against that key. Now it is known, so it is considered, once.
	if p.WitnessKey != "" && (before == nil || before.WitnessKey == "") {
		if c, err := s.DataStore.GetContact(p.AID); err == nil && c != nil && c.ContactSource == witness.ContactSourceInboundConfirmed {
			s.onContactAccepted(p.AID)
		}
	}
	return nil
}

// saysSomethingNew is whether p says anything of its contact that is not held.
//
// It takes contactSaysMu, and is asked after p's log is kept here. So an answer
// being kept meanwhile on the strength of an earlier log is either refused,
// because the log changed, or seen here, where a proof then puts it right.
func (s *CoreServer) saysSomethingNew(p whatItPublished) (bool, error) {
	s.contactSaysMu.Lock()
	defer s.contactSaysMu.Unlock()
	m, err := s.WitnessService.ContactMetaFor(p.AID)
	if err != nil {
		return false, fmt.Errorf("what is held of it cannot be read: %w", err)
	}
	if m == nil {
		m = &witness.ContactMeta{}
	}
	says := func(now, before string) bool { return now != "" && now != before }
	return says(p.WitnessKey, m.WitnessKey) || says(p.BackendType, m.BackendType) || says(p.EntityType, m.EntityType), nil
}

// keepAKindToShow keeps the kind p states, unproved, for a contact whose kind is
// not held yet. It is kept as witness.UnprovedKind, which every boundary reads
// as unknown, so nothing is decided by it, whatever else is learned of the
// contact later. The latest one said is shown.
func (s *CoreServer) keepAKindToShow(p whatItPublished) {
	s.contactSaysMu.Lock()
	defer s.contactSaysMu.Unlock()
	m, err := s.WitnessService.ContactMetaFor(p.AID)
	if err != nil || (m != nil && witness.NormaliseEntityType(m.EntityType) != witness.EntityUnknown) {
		return
	}
	s.WitnessService.RecordContactCapability(p.AID, "", "", witness.UnprovedKind(p.EntityType))
}

// keepAContactsLog is nil where records is, or has now become, the verified log
// held for aid. A log that does not verify, or does not carry on from the
// verified one held, is refused and changes nothing.
func (s *CoreServer) keepAContactsLog(aid string, records []map[string]interface{}) error {
	held, err := s.DataStore.GetContactKEL(aid)
	if err != nil {
		return fmt.Errorf("the key log held cannot be read: %w", err)
	}
	if held != nil && held.KelVerified && theSameLog(held.KEL, records) {
		return nil
	}
	v, err := s.KeriDriver.ValidateKEL(aid, records)
	switch {
	case err != nil:
		return fmt.Errorf("its key log could not be checked: %w", err)
	case !v.KelVerified:
		return errors.New("its key log did not verify")
	case v.CurrentPublicKey == "":
		return errors.New("its key log names no one key that signs for it alone, so no address can prove it holds it")
	}
	return s.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: aid, KEL: records, KelVerified: true, CurrentPublicKey: v.CurrentPublicKey,
		EventsValidated: v.EventsValidated, ValidatedAt: time.Now().UTC().Format(time.RFC3339),
		Witnessed: v.Witnessed,
	})
}
