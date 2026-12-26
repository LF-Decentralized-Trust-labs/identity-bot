package server

import (
	"log"

	"identity-agent-core/keysetfiles"
)

// holdTheLists keeps every list this server holds in memory from being used
// while a restore, or its put-back, replaces the files they are kept in
// (recovery.Service.HoldTheLists). The function it answers loads each again from
// its file and lets the uses go on, so a restored machine lists what its copy
// held without being started again, and what somebody makes meanwhile is added
// to that.
//
// A list whose file cannot be loaded holds nothing from before, and never stops
// the restore. The owner's Asks and the vault are read at their next use,
// as after a start.
//
// It is also called while the server starts, for a put-back a stop interrupted,
// under the server's own lock: nothing here takes s.mu. The Asks are held first,
// since what reads them reads the other lists too.
func (s *CoreServer) holdTheLists() (loadAgain func()) {
	listed := s.theAssetsListed()
	s.assetsListedBefore.Store(&listed)
	q := s.ownerConsents()
	q.mu.Lock()
	held := []func() error{func() error {
		q.records, q.loaded = map[string]*ownerConsentRecord{}, false
		q.mu.Unlock()
		return nil
	}}
	if s.ActivityLog != nil {
		held = append(held, s.ActivityLog.HoldForARestore())
	}
	if s.Vault != nil {
		held = append(held, s.Vault.HoldForARestore())
	}
	if s.assetHandler != nil {
		held = append(held, s.assetHandler.Store.HoldForARestore())
	}
	if h := s.loginHandler; h != nil {
		held = append(held, h.Store.HoldForARestore(), h.InstalledApps.HoldForARestore(), h.BrowserSignIns.HoldForARestore())
	}
	if s.UpdateService != nil {
		held = append(held, s.UpdateService.HoldForARestore())
	}
	if s.directAIDs != nil {
		held = append(held, s.directAIDs.holdForARestore())
	}
	held = append(held, s.keyRegistry().holdForARestore())
	s.pairwiseFileMu.Lock()
	letTheMessagingKeysGo := keysetfiles.Hold()
	return func() {
		letTheMessagingKeysGo()
		s.tidyMessagingKeys.ask() // the restored ones are sealed without waiting for a message
		s.pairwiseFileMu.Unlock()
		for _, load := range held { // deferred: run last first, and past a panic in one
			defer func() {
				if err := load(); err != nil {
					log.Printf("[restore] a restored list could not be loaded: %v", err)
				}
			}()
		}
	}
}
