package backup

import "errors"

// ErrOwnerGaveNoSealKey means an owner is sealed into this Identity Agent but
// it was never given a key to seal its backups to. Its own seed is not a way
// in for an owned machine (ADR-029), so it sends its destinations nothing.
var ErrOwnerGaveNoSealKey = errors.New("this Identity Agent has an owner but was given no key " +
	"to seal its backups to, so it sends no backup anywhere")

// ownedWithNoSealKey reports an owner sealed in and no seal key recorded.
func (s *Service) ownedWithNoSealKey() bool {
	if s.HasAnOwner == nil || !s.HasAnOwner() {
		return false
	}
	cfg, err := s.ConfigStore.LoadConfig()
	return err != nil || len(cfg.SealToPublicKeysB64) == 0
}
