package server

import (
	"errors"
	"fmt"

	"identity-agent-core/backup"
)

// The Identity Agent's own identity signs every archive it writes
// (backup.ArchiveSigner). It signs with the key it holds of the key state in
// force, at the last event of the key log the archive carries, and finds the
// key state at any earlier place of its own log to check an archive made
// there (backup.LogSigner).

func (s *CoreServer) archiveSigner() backup.ArchiveSigner {
	return backup.LogSigner{
		Store: s.DataStore,
		OwnKey: func() ([]byte, error) {
			seed, err := s.identitySigningSeed()
			if errors.Is(err, errKeyElsewhere) {
				return nil, fmt.Errorf("%w: %v", backup.ErrCannotSignAsTheIdentity, err)
			}
			return seed, err
		},
		// What the identity's record says, with no secret read: its keys
		// were handed to its owners, or its witnessed log no longer lists
		// this machine's key.
		Holds: func() error {
			id, err := s.DataStore.GetIdentity()
			switch {
			case err != nil:
				return fmt.Errorf("the identity cannot be read: %w", err)
			case id == nil:
				return fmt.Errorf("%w: this Identity Agent has no identity", backup.ErrCannotSignAsTheIdentity)
			case id.HandedOver:
				return fmt.Errorf("%w: %v", backup.ErrCannotSignAsTheIdentity, errKeyElsewhere)
			case id.NoLongerListed != "":
				return fmt.Errorf("%w: %v", backup.ErrCannotSignAsTheIdentity, errNoLongerListed)
			}
			return nil
		},
	}
}
