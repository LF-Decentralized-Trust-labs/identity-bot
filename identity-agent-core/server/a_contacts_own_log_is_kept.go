package server

import (
	"encoding/base64"
	"fmt"
	"slices"
	"sync"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
	"identity-agent-core/keyderivation"
	"identity-agent-core/store"
)

// The key log of our own identifier with a contact is kept in the store, with
// every other key log, so it outlives a restart and is in every backup.
//
// Its first event is not kept until the log is first extended: it is made
// again, to the byte, from the root seed and the bytes in the contact's row. The log is
// read from the store each time it is extended, never carried on from what the
// engine holds, so it is the same after a restart, after a restore, and after
// an event that was made and could not be saved.

// contactLogName is the name the engine holds our identifier with a contact
// under. It is not the identifier: the public routes ask the engine for what
// they are asked for, and this log is not published there.
func contactLogName(contactAID string) string { return "rel-" + contactAID }

// isOursWithAContact is whether aid is our own identifier with a contact. A
// lookup that takes an identifier or an event from outside answers for one as
// it does for an identifier it has never heard of: only the contact is to know
// it is ours. Where the contacts cannot be read, the answer is that it is,
// except for this identity's own and an owner identity's held here, which are
// published whatever a contact's row names. A log of one is not kept
// without its contact (SaveContactEvent), except where the bytes in the
// contact's row do not make the identifier (forgetContact).
func (s *CoreServer) isOursWithAContact(aid string) bool {
	if id, err := s.DataStore.GetIdentity(); err == nil && id != nil && id.AID == aid {
		return false
	}
	if _, owner, err := s.DataStore.MachineOwnerIdentity(aid); err == nil && owner {
		return false
	}
	contacts, err := s.DataStore.GetContacts()
	return err != nil || slices.ContainsFunc(contacts, func(c store.ContactRecord) bool {
		return c.RelationshipAID != "" && c.RelationshipAID == aid
	})
}

// issueAsWeAreKnownTo issues a credential from our own identifier with a
// contact, outside a registry, and keeps the event that anchors it. It returns
// that event's signature. Where the event cannot be kept nothing is issued:
// nobody has seen it, and the next one is made from the log as it is stored.
func (s *CoreServer) issueAsWeAreKnownTo(c store.ContactRecord, claims map[string]interface{}, schemaSAID string,
	edges map[string]interface{}) (*drivers.DriverIssueCredentialResponse, string, error) {
	lock, _ := s.contactLogs.LoadOrStore(c.RelationshipAID, &sync.Mutex{})
	lock.(*sync.Mutex).Lock()
	defer lock.(*sync.Mutex).Unlock()

	if err := s.loadContactLog(c); err != nil {
		return nil, "", fmt.Errorf("the key log of our identifier with %s: %w", c.AID, err)
	}
	res, err := s.KeriDriver.IssueCredential(contactLogName(c.AID), claims, schemaSAID, c.AID, edges)
	if err != nil {
		return nil, "", err
	}
	raw, err := base64.StdEncoding.DecodeString(res.IxnRawBytesB64)
	if err != nil {
		return nil, "", fmt.Errorf("the anchoring event's bytes: %w", err)
	}
	seed, err := s.signingSeedForAID(c.RelationshipAID)
	if err != nil {
		return nil, "", err
	}
	defer clear(seed)
	sig, err := signEventBytes(raw, seed)
	if err != nil {
		return nil, "", err
	}
	anchor, err := s.ownInteractionRecord(c.RelationshipAID, res.IxnEvent, res.IxnRawBytesB64, res.SequenceNumber, sig)
	if err != nil {
		return nil, "", err
	}
	if err := s.keepAnEntryOf(c.RelationshipAID, func() error { return s.DataStore.SaveContactEvent(c.AID, anchor) }); err != nil {
		return nil, "", fmt.Errorf("the anchoring event could not be kept, so nothing was issued: %w", err)
	}
	return res, sig, nil
}

// loadContactLog has the engine hold our identifier with a contact as the
// store keeps its log. The engine takes the log whole or not at all: carrying
// on from part of one would sign a second event where the contact may have
// been shown another.
func (s *CoreServer) loadContactLog(c store.ContactRecord) error {
	events, err := s.DataStore.GetEvents(c.RelationshipAID)
	if err != nil {
		return err
	}
	if len(events) == 0 || events[0].SequenceNumber != 0 {
		root, err := storedRootSeed(s.DataDir)
		if err != nil {
			return err
		}
		founding, err := contactFounding(root, c)
		if err != nil {
			return err
		}
		if err := s.keepAnEntryOf(c.RelationshipAID, func() error { return s.DataStore.SaveContactEvent(c.AID, founding) }); err != nil {
			return err
		}
		events = append([]store.EventRecord{founding}, events...)
	}
	req := reloadRequestOf(events)
	if len(req.KEL) != len(events) {
		return fmt.Errorf("an event kept in it cannot be read, so it is not extended")
	}
	req.Name, req.AID = contactLogName(c.AID), c.RelationshipAID
	_, err = s.KeriDriver.ReloadIdentity(req)
	return err
}

// forgetContact deletes a contact and, with it, the key log of our own
// identifier with it, whose key goes with the contact's row. The log is
// deleted only where the row's bytes make that identifier: a row that names
// another log takes nothing with it but itself. Where a log is kept and the
// root seed cannot be read to tell, no contact or log is deleted.
//
// The contact's messaging keys go first (forgetPeer): were the rest then to
// fail, a contact still kept has them fetched again when it next writes.
func (s *CoreServer) forgetContact(c store.ContactRecord) error {
	defer s.logsShowed.forget() // what our log with them anchored goes with it
	if c.RelationshipAID == "" || len(c.KeyBytes) == 0 {
		return s.forgetPeer(c.AID, func() error { return s.DataStore.DeleteContact(c.AID) })
	}
	// Read before the messaging keys are closed to everybody else, which wait.
	root, err := storedRootSeed(s.DataDir)
	return s.forgetPeer(c.AID, func() error { return s.forgetContactAndOurLog(c, root, err) })
}

// forgetContactAndOurLog is forgetContact once the messaging keys are gone. err
// is why there is no root seed.
func (s *CoreServer) forgetContactAndOurLog(c store.ContactRecord, root []byte, err error) error {
	if err != nil {
		if events, readErr := s.DataStore.GetEvents(c.RelationshipAID); readErr == nil && len(events) == 0 {
			return s.DataStore.DeleteContact(c.AID)
		}
		return fmt.Errorf("the key log kept for this contact could not be told from another: %w", err)
	}
	if _, err := contactFounding(root, c); err != nil {
		return s.DataStore.DeleteContact(c.AID)
	}
	return s.DataStore.DeleteContactAndOurLog(c.AID, c.RelationshipAID)
}

// contactFounding is the first event of our identifier with a contact, made
// again from the root seed and the bytes in the contact's row, and signed. It
// is refused unless it founds the identifier the contact knows.
func contactFounding(root []byte, c store.ContactRecord) (store.EventRecord, error) {
	if err := keyderivation.CheckScheme(c.KeyScheme); err != nil {
		return store.EventRecord{}, err
	}
	keys, err := contractKeysOf(root, keyderivation.Contact, 0, c.KeyBytes)
	if err != nil {
		return store.EventRecord{}, err
	}
	defer clear(keys.Key)
	raw, err := keriengine.InceptionOf(keys.PublicKey, keys.NextPublicKey, keys.NextDigests[1])
	if err != nil {
		return store.EventRecord{}, err
	}
	ev, err := keri.ParseEvent(raw)
	if err != nil {
		return store.EventRecord{}, err
	}
	if ev.Identifier != c.RelationshipAID {
		return store.EventRecord{}, fmt.Errorf("the key kept for it founds %s and not %s", ev.Identifier, c.RelationshipAID)
	}
	sig, err := signEventBytes(raw, keys.Key.Seed())
	if err != nil {
		return store.EventRecord{}, err
	}
	return store.EventRecord{
		AID: c.RelationshipAID, SequenceNumber: 0, EventType: "icp", EventJSON: string(raw),
		PublicKey: keys.PublicKey, NextKeyDigest: keys.NextDigests[0],
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		RawBytesB64: base64.StdEncoding.EncodeToString(raw), CesrSignature: sig,
	}, nil
}
