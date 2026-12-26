package store

import (
	"fmt"
	"path/filepath"
	"sort"
)

// WaitingForTheOwner is the status of a contact that asked to connect and that
// the owner has not answered.
const WaitingForTheOwner = "pending_inbound"

func (s *SQLiteStore) KeepRequestToConnect(request ContactRecord, most int) (bool, error) {
	request.Status = WaitingForTheOwner
	tx, err := s.db.Begin()
	if err != nil {
		return false, fmt.Errorf("failed to keep a request to connect: %w", err)
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "contacts"); err != nil {
		return false, fmt.Errorf("failed to keep a request to connect: %w", err)
	}
	if held, err := getContact(tx, request.AID); err != nil || held != nil {
		return false, err
	}
	if err := saveContact(tx, request); err != nil {
		return false, err
	}
	// The new one is always kept, whatever the clock said when the others came.
	if _, err := tx.Exec(`
		DELETE FROM contacts WHERE aid IN (
			SELECT aid FROM contacts
			 WHERE status = ? AND relationship_aid = '' AND key_bytes IS NULL AND aid <> ?
			 ORDER BY discovered_at DESC, rowid DESC
			 LIMIT -1 OFFSET ?)`, WaitingForTheOwner, request.AID, max(most-1, 0)); err != nil {
		return false, fmt.Errorf("failed to make room for a request to connect: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to keep a request to connect: %w", err)
	}
	return true, nil
}

func (s *FileStore) KeepRequestToConnect(request ContactRecord, most int) (bool, error) {
	request.Status = WaitingForTheOwner
	s.mu.Lock()
	defer s.mu.Unlock()

	contacts, err := s.loadContacts()
	if err != nil {
		return false, err
	}
	var waiting []ContactRecord // in the order they were kept
	for _, c := range contacts {
		if c.AID == request.AID {
			return false, nil
		}
		if c.Status == WaitingForTheOwner && c.RelationshipAID == "" && len(c.KeyBytes) == 0 {
			waiting = append(waiting, c)
		}
	}
	sort.SliceStable(waiting, func(i, j int) bool { return waiting[i].DiscoveredAt < waiting[j].DiscoveredAt })
	goes := map[string]bool{}
	for _, c := range waiting[:max(len(waiting)-max(most-1, 0), 0)] {
		goes[c.AID] = true
	}
	kept := make([]ContactRecord, 0, len(contacts)+1)
	for _, c := range contacts {
		if !goes[c.AID] {
			kept = append(kept, c)
		}
	}
	return true, s.writeJSON(filepath.Join(s.dir, "contacts.json"), append(kept, request))
}
