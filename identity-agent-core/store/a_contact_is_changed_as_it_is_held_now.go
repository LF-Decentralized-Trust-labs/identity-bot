package store

import (
	"fmt"
	"path/filepath"
)

// A contact that is read, changed and saved by its caller is written back whole,
// also where somebody removed or changed it in between. ChangeContact is one
// step instead, for whoever changes something about a contact that is there.

func (s *SQLiteStore) ChangeContact(aid string, change func(*ContactRecord) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("failed to change contact: %w", err)
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "contacts"); err != nil {
		return fmt.Errorf("failed to change contact: %w", err)
	}
	contact, err := getContact(tx, aid)
	if err != nil {
		return err
	}
	if contact == nil {
		return ErrNoSuchContact
	}
	if err := change(contact); err != nil {
		return err
	}
	if err := saveContact(tx, *contact); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *FileStore) ChangeContact(aid string, change func(*ContactRecord) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	contacts, err := s.loadContacts()
	if err != nil {
		return err
	}
	for i := range contacts {
		if contacts[i].AID == aid {
			if err := change(&contacts[i]); err != nil {
				return err
			}
			return s.writeJSON(filepath.Join(s.dir, "contacts.json"), contacts)
		}
	}
	return ErrNoSuchContact
}
