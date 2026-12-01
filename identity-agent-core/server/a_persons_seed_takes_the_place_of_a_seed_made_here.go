package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/relay"
	"identity-agent-core/store"
)

// A person's root seed given to an Identity Agent that made a seed of its own
// first.
//
// An Identity Agent started with a relay named enrols with it at once, and the
// enrolment key derives from the root seed, so one that holds no seed makes
// one (loadRelayEnrolment). A device a person then founds their own identity
// on is handed the seed their recovery words produce a moment later. That
// handoff was refused, because a different seed was established, and the
// device kept a seed no words reproduce: its backups opened nowhere else.
//
// The seed made here now gives way (secureenclave.GiveAPersonsRootSeed), but
// only where nothing outside this machine holds anything made from it. That
// is decided by nothingOutsideHoldsThisMachinesSeed, from what this machine
// has recorded, and it answers "something does" wherever it cannot tell.
// Anything made from the old seed is then dropped (dropWhatTheOldSeedMade)
// and made again from the new one.
//
// A machine that answers to an owner never reaches this: it is refused before
// (refuseWhenThisComputerAnswersToSomebody), and its own seed is the one it
// keeps for good.

// indexesAllocated is the part of a store that says how many pairwise indexes
// each pool has ever handed out.
type indexesAllocated interface {
	RelationshipIndexesAllocated() (map[string]int, error)
}

// nothingOutsideHoldsThisMachinesSeed answers nil only when nothing derived
// from the seed this machine made for itself is held by anybody else, or
// would be lost with it: no identity, no owner, no founding or restore under
// way, and no identifier, key or sealed thing made from it beyond the relay
// enrolments, which dropWhatTheOldSeedMade gives up. Otherwise it says what
// depends on the seed.
//
// Called with seedInUse held for writing, so no pairwise identifier is being
// minted from the old seed while this is answered, and with foundingMu held,
// so no founding begins.
func (s *CoreServer) nothingOutsideHoldsThisMachinesSeed() error {
	if s.DataStore == nil {
		return errors.New("this Identity Agent has no store to tell what depends on its seed")
	}
	// An identity, or a store that cannot say.
	if id, err := s.DataStore.GetIdentity(); err != nil {
		return fmt.Errorf("whether this Identity Agent holds an identity could not be read: %w", err)
	} else if id != nil && id.AID != "" {
		return errors.New("this Identity Agent holds an identity")
	}
	// An owner sealed in. A record that is there and cannot be read counts.
	if _, err := s.sealedOwnerAuthority(); !errors.Is(err, errNoOwnerSealed) {
		return errors.New("this Identity Agent has an owner sealed in")
	}
	// A front end for an Identity Agent kept elsewhere holds a controller key
	// that Identity Agent granted.
	if front, err := s.whatThisCoreIsAFrontEndFor(); err != nil || front != nil {
		return errors.New("this installation is the front end for an Identity Agent kept elsewhere")
	}
	// A founding or a restore under way, or expected.
	if _, err := s.DataStore.LiveExchange(); !errors.Is(err, store.ErrNoSuchExchange) {
		return errors.New("a founding or a restore is under way here")
	}
	expectedClaim.Lock()
	expecting := expectedClaim.set
	expectedClaim.Unlock()
	if expecting {
		return errors.New("this machine is waiting to be claimed or restored")
	}
	if len(s.recoveryService().InProgress()) > 0 {
		return errors.New("a recovery is under way here")
	}

	// Every pairwise key is the seed and an index, and every index comes from
	// a pool's counter. So the counters say which kinds of key were ever made.
	counted, ok := s.DataStore.(indexesAllocated)
	if !ok {
		return errors.New("this Identity Agent's store cannot say which keys were made from its seed")
	}
	pools, err := counted.RelationshipIndexesAllocated()
	if err != nil {
		return fmt.Errorf("which keys were made from this seed could not be read: %w", err)
	}
	for pool, n := range pools {
		if n > 0 && pool != privateRelay.pool && pool != publicRelay.pool {
			return fmt.Errorf("keys were made from this seed in the %q pool", pool)
		}
	}
	// Every identifier minted from the seed took an index from a pool, so the
	// counters above have already said that nothing but relay enrolments was
	// ever made: however many of those there were, each is given up. A name
	// or a domain at a public relay is an address somebody may have been
	// given, and is not.
	for _, kind := range []relayKind{privateRelay, publicRelay} {
		rec, found, err := loadRelayEnrollment(s.DataDir, kind.record)
		if err != nil {
			return fmt.Errorf("the recorded %s relay enrolment could not be read: %w", kind.mode, err)
		}
		if !found {
			continue
		}
		for _, a := range rec.Allocations {
			if a.Kind != "" && a.Kind != relay.KindPrivate {
				return errors.New("this Identity Agent holds a public address at a relay")
			}
		}
	}
	// Messaging keys prepared from the seed are an anchor a founding may
	// commit to.
	if _, err := os.Stat(s.messagingKeyPath()); err == nil || !os.IsNotExist(err) {
		return errors.New("messaging keys were prepared from this seed")
	}
	// Sign-in relationships keep their own counter.
	if s.loginHandler != nil && s.loginHandler.Store != nil &&
		(len(s.loginHandler.Store.All()) > 0 || s.loginHandler.Store.NextRelationshipIndex() != 1) {
		return errors.New("a sign-in relationship was made from this seed")
	}
	// An asset's key is the seed and an index taken from the asset's own name.
	if s.assetHandler != nil && s.assetHandler.Store != nil {
		assets, err := s.assetHandler.Store.ListAssets()
		if err != nil {
			return fmt.Errorf("the assets held here could not be read: %w", err)
		}
		if len(assets) > 0 {
			return errors.New("an asset's key was made from this seed")
		}
	} else if s.assetStoreErr != nil {
		return errors.New("the assets held here could not be read")
	}
	// The credential vault is sealed under a key the seed derives. Asked of
	// the file, not of the vault: opening it would have this process hold the
	// old seed's key, and what it lists leaves out the secrets it keeps.
	if s.Vault != nil && s.Vault.Exists() {
		return errors.New("the credential vault is sealed under this seed")
	}
	// An archive this machine wrote is opened by its seed. One is refused
	// before a machine is founded (backup.ErrBeingFounded), and this looks
	// anyway.
	if backup.NewestExportAt(filepath.Join(s.DataDir, "exports")) != "" {
		return errors.New("a backup was written under this seed")
	}
	if status, err := s.backupService().Status(); err != nil {
		return fmt.Errorf("whether a backup was written under this seed could not be read: %w", err)
	} else if status.LastBackupAt != "" {
		return errors.New("a backup was written under this seed")
	} else {
		for _, run := range status.History {
			if run.Success {
				return errors.New("a backup was written under this seed")
			}
		}
	}
	return nil
}

// dropWhatTheOldSeedMade forgets what was made from the seed a person's seed
// has just replaced: the vault key held in memory, each relay enrolment
// record, and every identifier this Identity Agent minted and published. The index each used is not given
// out again. It returns the relay manager running on the old enrolment, if
// any, for giveUpTheRelayOf to end once the locks this runs under are let go.
func (s *CoreServer) dropWhatTheOldSeedMade() *relay.Manager {
	s.mu.Lock()
	old := s.RelayManager
	s.mu.Unlock()

	// The vault key this process holds, if anything asked for it, derives from
	// the old seed. Kept, it would seal what is stored next under a key no
	// later start derives.
	if s.Vault != nil {
		s.Vault.ForgetKey()
	}

	s.relayRecordMu.Lock()
	for _, kind := range []relayKind{privateRelay, publicRelay} {
		if err := os.Remove(relayEnrollmentPath(s.DataDir, kind.record)); err != nil && !os.IsNotExist(err) {
			// Left behind, it is found unusable at the next enrolment, which
			// makes a fresh one: its key is no longer the one this seed derives.
			log.Printf("[relay] the %s enrolment made from the seed given up was not removed: %v", kind.mode, err)
		}
	}
	s.relayRecordMu.Unlock()

	// Every identifier this Identity Agent minted was a relay enrolment (the
	// pools said so), whether or not an enrolment record still names it: a
	// device told of another relay enrols again and leaves the first behind.
	// All of them go, from the record and from what is published.
	s.pairwiseFileMu.Lock()
	if err := atomicfile.Write(filepath.Join(s.DataDir, pairwiseFile), []byte("{}"), 0o600); err != nil {
		log.Printf("[pairwise] the identifiers made from the seed given up were not removed from the record: %v", err)
	}
	s.pairwiseFileMu.Unlock()
	s.forgetPublishedPairwise()
	return old
}

// giveUpTheRelayOf ends the relay session that ran on an enrolment made from a
// seed since replaced, gives its addresses back, and enrols again from the
// new seed, at a new address. Called with no lock held: ending a session waits
// for it, and a request it is serving may be waiting on one.
//
// Nobody was given the old address. A private address is handed out per
// relationship and there was none, and an Identity Agent holding a public
// name or domain is not one whose seed is replaced. A relay that cannot be
// reached keeps the address reserved for an enrolment that no longer exists.
func (s *CoreServer) giveUpTheRelayOf(old *relay.Manager) {
	if old != nil {
		ctx, cancel := context.WithTimeout(s.backgroundContext(), 3*time.Second)
		for _, a := range old.Allocations() {
			if err := old.Release(ctx, a.Label); err != nil {
				log.Printf("[relay] an address of the enrolment given up was not given back: %v", err)
			}
		}
		cancel()
	}
	// Ends that session, and whatever was still enrolling.
	s.nextRelayGeneration()
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running {
		s.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { s.startRelayUnder(ctx) })
	}
}
