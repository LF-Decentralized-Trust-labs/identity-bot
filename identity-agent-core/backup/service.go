package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup/remote"
	"identity-agent-core/devicekind"
	"identity-agent-core/store"

	"github.com/google/uuid"
	"sort"
	"strings"
	"sync"
)

type remoteBackend interface {
	Push(ctx context.Context, objectKey string, archive remote.Archive) error
	Pull(ctx context.Context, objectKey string) ([]byte, error)
	List(ctx context.Context, prefix string) ([]string, error)
}

var remoteBackendFactory = func(dest Destination, creds RemoteCredentialSecrets) (remoteBackend, error) {
	return remote.NewBackend(toRemoteDestination(dest), toRemoteCredentials(creds))
}

func toRemoteDestination(dest Destination) remote.DestinationConfig {
	return remote.DestinationConfig{
		Provider:  dest.CloudProvider,
		Bucket:    dest.CloudBucket,
		Prefix:    dest.CloudPrefix,
		Endpoint:  dest.CloudEndpoint,
		Region:    dest.CloudRegion,
		RemoteURL: dest.RemoteURL,
	}
}

func toRemoteCredentials(creds RemoteCredentialSecrets) remote.CredentialSecrets {
	return remote.CredentialSecrets{
		AccessKey:          creds.AccessKey,
		SecretKey:          creds.SecretKey,
		SessionToken:       creds.SessionToken,
		Username:           creds.Username,
		Password:           creds.Password,
		AccountName:        creds.AccountName,
		ServiceAccountJSON: creds.ServiceAccountJSON,
		OAuthRefreshToken:  creds.OAuthRefreshToken,
		OAuthClientID:      creds.OAuthClientID,
		OAuthClientSecret:  creds.OAuthClientSecret,
	}
}

// Service orchestrates backup export, push, and status.
type Service struct {
	DataDir         string
	Store           store.Store
	ConfigStore     *ConfigStore
	CredentialStore *CredentialStore
	Pusher          *PairedPusher
	Scheduler       *Scheduler
	failures        int
	// underWay is the record of the backups begun and not ended
	// (a_backup_that_did_not_finish_waits.go).
	underWay underWay

	// HasAnOwner reports whether an owner is sealed into this Identity Agent.
	// Nil is read as no owner. See ErrOwnerGaveNoSealKey.
	HasAnOwner func() bool

	// Kind is the declared kind of device this Identity Agent runs on, which
	// decides what its backup status may say and whether it writes a backup
	// at all (what_a_backup_status_may_say.go). Undeclared is no kind that
	// may say "verified".
	Kind devicekind.Kind
	// TheSeedMakesTheIdentitysKey reports whether the root seed stored here
	// derives the key this Identity Agent's identity is in force with. Nil is
	// read as no.
	TheSeedMakesTheIdentitysKey func() bool
	// TheSeedIsATwentyFourWordPhrases reports whether the stored root seed
	// is known to be one a 24-word recovery phrase makes
	// (secureenclave.SeedIsKnownToComeFromTwentyFourWords). Only then does a
	// person's device back up and call a backup verified: this version opens
	// an archive with 24 words alone. Nil is false.
	TheSeedIsATwentyFourWordPhrases func() bool

	// ArchiveSigner signs every archive as the Identity Agent's own identity,
	// and finds its key state again to check them. With none, or where it
	// cannot sign, no archive is written (ErrCannotSignAsTheIdentity).
	ArchiveSigner ArchiveSigner

	// Google is the app's OAuth client and where its endpoints are; nil reads
	// the client from the environment.
	Google     *GoogleSignIn
	googleOnce sync.Once
}

func NewService(dataDir string, st store.Store) *Service {
	cs := NewConfigStore(dataDir)
	credStore, err := NewCredentialStore(dataDir)
	if err != nil {
		log.Printf("[backup] credential store init failed: %v", err)
	}
	svc := &Service{
		DataDir:         dataDir,
		Store:           st,
		ConfigStore:     cs,
		CredentialStore: credStore,
		Pusher:          NewPairedPusher(),
	}
	svc.Scheduler = NewScheduler(svc)
	return svc
}

func (s *Service) Collector() *Collector {
	return &Collector{DataDir: s.DataDir, Store: s.Store}
}

// NotifyEvent schedules a debounced backup for a store-layer change.
func (s *Service) NotifyEvent(reason EventReason) {
	if s == nil || s.Scheduler == nil {
		return
	}
	s.Scheduler.TriggerEvent(string(reason))
}

// Export writes an encrypted archive to disk and optionally pushes to destinations.
func (s *Service) Export(mnemonic, passphrase, destPath string, tiers []string) (*ExportResult, error) {
	return s.ExportWithReason(mnemonic, passphrase, destPath, tiers, "")
}

// Each of the three below is a backup a person asked for (APersonAsked): a
// timer, a change, or a front end by itself goes through the scheduler,
// WriteACopyIfTheOneHereIsBehind or ExportForTheOwnersDevice.

// ExportWithSeed is Export for a caller that already holds the seed in bytes.
//
// The distinction matters at the edge rather than here: a root device reads its
// own wrapped seed off disk instead of asking its owner to type the words, so
// the secret never travels to take a backup. Both paths derive the same key.
//
// It is the backup a person asked for, so it is always full: they may save the
// file somewhere else and restore from it alone. It is written to this device
// only, goes to no destination and leaves the schedule's chain and status
// alone (ReasonAskedFor).
func (s *Service) ExportWithSeed(mnemonic, seedB64, passphrase, destPath string, tiers []string) (*ExportResult, error) {
	return s.exportAskedBy(mnemonic, seedB64, passphrase, destPath, tiers, ReasonAskedFor, APersonAsked)
}

// ExportWithReason creates a full or delta archive based on schedule and delta chain health.
func (s *Service) ExportWithReason(mnemonic, passphrase, destPath string, tiers []string, reason string) (*ExportResult, error) {
	return s.exportAskedBy(mnemonic, "", passphrase, destPath, tiers, reason, APersonAsked)
}

// ErrBeingFounded is a backup or export asked of an Identity Agent that is
// not founded: one with no identity of its own, or one whose founding is
// under way. "Before it is founded a machine refuses every backup and
// export" (ADR-087 Amendment 1 item 4): a prepared founding's salt is erased
// if it never commits, and a copy taken before then would outlive that
// erasure. Before founding there is no identity whose keys, credentials or
// relationships a backup exists to carry.
var ErrBeingFounded = errors.New("this Identity Agent is not founded yet, and takes no backup or export until it is")

// FoundingGate is held for writing by whatever begins a founding, and for
// reading by a backup from its check that nothing is being founded to the
// end of its collection, so no founding salt can enter a backup's snapshot
// between the two.
var FoundingGate sync.RWMutex

// BeingFounded reports whether this Identity Agent is not founded: it holds
// no identity of its own, or an exchange of any kind that has not ended. A
// restore going live holds the identity before it is the identity's to back
// up, and a copy of its database taken then would carry the live exchange to
// whichever machine restores it.
func (s *Service) BeingFounded() bool {
	if s.Store == nil {
		return false
	}
	if _, err := s.Store.LiveExchange(); !errors.Is(err, store.ErrNoSuchExchange) {
		return true
	}
	id, err := s.Store.GetIdentity()
	return err != nil || id == nil
}

// exportWithReason is a backup nobody asked for: the schedule's.
func (s *Service) exportWithReason(mnemonic, seedB64, passphrase, destPath string, tiers []string, reason string) (*ExportResult, error) {
	return s.exportAskedBy(mnemonic, seedB64, passphrase, destPath, tiers, reason, NobodyAsked)
}

// aRunToTheDestinations is held by the one run to the destinations there is
// at a time, whatever began it: the clock, a change, or a person.
var aRunToTheDestinations sync.Mutex

func (s *Service) exportAskedBy(mnemonic, seedB64, passphrase, destPath string, tiers []string, reason string, asked WhoAsked) (result *ExportResult, err error) {
	FoundingGate.RLock()
	defer FoundingGate.RUnlock()
	if s.BeingFounded() {
		return nil, ErrBeingFounded
	}
	start := time.Now()
	collector := s.Collector()
	opts := DefaultCollectOptions(tiers)
	if len(tiers) == 0 {
		cfg, _ := s.ConfigStore.LoadConfig()
		opts.Tiers = cfg.DefaultTiers
	}
	hasTier1 := false
	for _, t := range opts.Tiers {
		if t == TierCritical {
			hasTier1 = true
		}
	}
	if !hasTier1 {
		opts.Tiers = append([]string{TierCritical}, opts.Tiers...)
	}

	// A backup a person asked for and one to carry away go to no destination,
	// so neither is a backup run: what status says about this machine's
	// backups is left as the scheduled runs made it, success or failure.
	standalone := reason == ReasonAskedFor || reason == ReasonToCarry
	if !standalone {
		// One run to the destinations at a time: two would read and move one
		// chain, and each would be recorded as the archive that follows.
		aRunToTheDestinations.Lock()
		defer aRunToTheDestinations.Unlock()
	}
	recordFailure := s.recordFailure
	if standalone {
		recordFailure = func([]string, error, time.Duration) {}
	}

	// An archive to carry away must be sealed to an owner, or the machine
	// could open it itself. Checked here, after whatever refuses every backup
	// at the top of this path and before anything is collected, so such a
	// refusal is the answer when both apply.
	if reason == ReasonToCarry {
		owners, err := s.sealRecipients()
		if err != nil {
			return nil, err
		}
		if len(owners) == 0 {
			return nil, ErrNoOwnerToSealTo
		}
	}

	deltaState, err := s.ConfigStore.LoadDeltaState()
	if err != nil {
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}

	forceFull := false
	chainReset := false
	if deltaState.ChainDigestQB64 != "" {
		if err := deltaState.VerifyChain(); err != nil {
			log.Printf("[backup] delta chain mismatch, discarding chain: %v", err)
			deltaState = ResetDeltaState()
			forceFull = true
			chainReset = true
		}
	}

	// No backup that only its writer could open. Asked before anything is
	// collected, and answered with its own code. An Identity Agent with an
	// owner and no key to seal to is answered by that refusal instead, where
	// the backup was to go to a destination.
	if cfg, cerr := s.ConfigStore.LoadConfig(); cerr != nil {
		recordFailure(opts.Tiers, cerr, time.Since(start))
		return nil, cerr
	} else if s.nothingElseCouldOpenWhatItWrites(cfg) && (standalone || !s.ownedWithNoSealKey()) {
		log.Printf("[backup] %v", ErrNothingElseCouldOpenIt)
		return nil, ErrNothingElseCouldOpenIt
	}

	// No backup this Identity Agent cannot sign as its identity: a restore
	// refuses one that is not signed, so none is written. Asked before
	// anything is collected, after the refusals above, so each of those is
	// the answer where both apply.
	if err := s.canSignAsTheIdentity(); err != nil {
		log.Printf("[backup] no backup is written: %v", err)
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}

	// A destination that has never received a FULL archive gets one.
	//
	// Deltas restore only on top of a full archive, so a destination holding
	// nothing but deltas holds nothing anybody can recover from. Without this
	// the sequence any sensible person follows — add a destination, take a
	// backup — leaves them with a destination that cannot restore, and it stays
	// that way until the next scheduled compaction, up to a month later. Add a
	// host, take a backup, and the Identity Agent still reports nothing off
	// this device that can be recovered from. It is reporting correctly.
	//
	// Keyed on the last FULL rather than the last success, and the difference
	// matters twice. A destination that has only ever taken deltas has a recent
	// success and holds nothing restorable, so keying on success would leave
	// every destination that already exists broken and fix only new ones.
	//
	// And it is rate-limited rather than latched. Keying on "has never
	// succeeded" meant one permanently unreachable destination made EVERY
	// backup a full one, forever, silently killing deltas for that agent — and
	// a paired machine whose offer is not turned on is exactly such a
	// destination, so that would be the common state rather than a rare one.
	//
	// On a machine with owners, a full archive from before its archives were
	// sealed to the owners alone counts as none: it carries a slot the
	// machine's own seed opens, and it would stay the base every delta builds
	// on until the next compaction. So each destination gets one owner-only
	// full archive, under the same rate limit. The older archives a
	// destination already holds are not rewritten or deleted.
	//
	// And on every Identity Agent, a full archive from before its archives
	// were signed by its identity counts as none: no restore takes it. So
	// each destination gets one signed full archive, the same way
	// (Config.ArchivesSignedSince).
	//
	// And on a machine whose owners changed, a full archive sealed to the
	// owners before counts as none: an owner brought in since cannot open it,
	// and a delta restores only on top of it. So each destination gets one
	// sealed to the owners now, the same way (DeltaState.SealedTo).
	sealsTo := ""
	if cfg, cerr := s.ConfigStore.LoadConfig(); cerr == nil {
		sealsTo = cfg.WhoItSealsTo()
	}
	if sealsTo != "" && deltaState.SealedTo != sealsTo {
		deltaState.OwnerOnlySince = ""
	}
	if !forceFull {
		if cfg, cerr := s.ConfigStore.LoadConfig(); cerr == nil {
			owned := len(cfg.SealToPublicKeysB64) > 0
			for _, d := range cfg.Destinations {
				if !d.Enabled {
					continue
				}
				if d.holdsTheChainsCompleteArchive(deltaState.LastFullAt) && !cfg.madeBeforeArchivesWereSigned(d.LastFullAt) &&
					!(owned && (deltaState.OwnerOnlySince == "" || d.LastFullAt < deltaState.OwnerOnlySince)) {
					continue
				}
				// One that is failing is sent a complete archive at the next
				// run after its first failure, and after that once a day.
				if d.LastError != "" && d.FailedInARow > 1 && !readyToRetryFull(d, time.Now()) {
					continue
				}
				log.Printf("[backup] destination %s holds no complete archive a restore would take, "+
					"so this archive is full rather than a delta", d.ID)
				forceFull = true
				break
			}
		}
	}

	snapshotType, compaction := DecideSnapshotType(deltaState, reason, forceFull)
	if chainReset {
		compaction = true
	}

	// An archive written to this device and going nowhere else is written a
	// section at a time, and never held whole in memory
	// (a_copy_is_written_a_section_at_a_time.go), and so is one made to be
	// carried away, whose body is kept in a file apart from its header
	// (a_copy_to_carry_leaves_through_a_file.go), and so is one for a
	// destination (an_archive_for_a_destination_leaves_through_a_file.go).
	// Only an archive asked for as bytes is collected and held whole.
	onDisk := standalone && destPath != ""
	apart := reason == ReasonToCarry || !standalone

	// Each of those needs room on the volume, asked for before anything is
	// written (a_copy_needs_room_before_it_is_begun.go). One that holds only
	// what changed is asked about again once what changed is known.
	files := 0
	switch {
	case apart:
		files = 1
	case onDisk:
		files = 2
	}
	// Where it is an archive for the destinations that has no room, each of
	// them is owed it and was not sent it, and that is recorded as its error.
	toldTheDestinations := false
	noRoomForTheDestinations := func(rerr error) {
		var none *ErrNoRoomForACopy
		if standalone || toldTheDestinations || !errors.As(rerr, &none) {
			return
		}
		toldTheDestinations = true
		s.noteThatNoDestinationWasSent(rerr)
	}
	noRoom := func(rerr error) (*ExportResult, error) {
		log.Printf("[backup] no copy is made: %v", rerr)
		s.noteWhetherTheCopyHereHadRoom(reason, rerr)
		noRoomForTheDestinations(rerr)
		recordFailure(opts.Tiers, rerr, time.Since(start))
		return nil, rerr
	}
	if files > 0 {
		// No more copies of the device's own than are kept, before room is
		// asked for: a device that holds more, from when more were kept,
		// would be refused for the room they take, and it is the making of
		// a new one that removes them.
		removed, terr := KeepNoMoreExportsThanAreKept(filepath.Join(s.DataDir, "exports"))
		if terr != nil {
			log.Printf("[backup] could not remove older exported archives: %v", terr)
		}
		if len(removed) > 0 {
			log.Printf("[backup] this device held more copies than the %d it keeps; removed the older: %v", ExportsKept, removed)
		}
		rerr := s.thereIsRoomForACopy(files)
		if snapshotType == SnapshotDelta {
			rerr = s.thereIsRoomToReadWhatChanged()
		}
		if rerr != nil {
			var said *ErrNoRoomForACopy
			if errors.As(rerr, &said) {
				said.Removed = removed
			}
			return noRoom(rerr)
		}
	}

	// From here a backup is being made. That it began is on the disk before
	// anything of it is, and that it ended when it has, so a start that finds
	// one begun and never ended knows it did not finish
	// (a_backup_that_did_not_finish_waits.go).
	itEnded, berr := s.begins(kindOf(reason), asked)
	if berr != nil {
		log.Printf("[backup] not begun: %v", berr)
		return nil, berr
	}
	hasEnded := false
	ended := func(err error) {
		if !hasEnded {
			hasEnded = true
			itEnded(err)
		}
	}
	defer func() {
		if p := recover(); p != nil {
			// It did not return: that it began stays on the disk, as when
			// the process ends, and whoever called is given the panic.
			ended(itDidNotReturn)
			panic(p)
		}
		if files > 0 {
			err = s.ranOutOfRoom(err, files)
			s.noteWhetherTheCopyHereHadRoom(reason, err)
			noRoomForTheDestinations(err)
		}
		ended(err)
	}()

	var fullBundle *PayloadBundle
	var pointers []ExternalDataPointer
	if !onDisk && !apart {
		fullBundle, pointers, err = collector.Collect(opts)
		if err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
	}

	// What only changed is found by a pass of its own, which reads every
	// section for its digest and holds none.
	var first *digestsOfEverySection
	var picked map[string]bool
	if apart && snapshotType == SnapshotDelta {
		first = &digestsOfEverySection{}
		if _, err = collector.collectInto(opts, first); err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
		var changed int64
		picked, changed = first.whatADeltaCarries(&deltaState, opts.Tiers)
		if rerr := s.thereIsRoomFor(changed, files); rerr != nil {
			return noRoom(rerr)
		}
		if betweenTheTwoPasses != nil {
			betweenTheTwoPasses()
		}
	}

	// Held whole only where it was asked for as bytes, which is always a
	// complete archive (DecideSnapshotType).
	archiveBundle := fullBundle

	pendingState := deltaState
	// The moment this chain's full archives became sealed to the owners alone.
	// sealsTo was read before anything was collected: owners changed while the
	// archive is made leave it named as sealed to the owners before, which
	// costs one more full archive and never leaves an owner out.
	if snapshotType == SnapshotFull && pendingState.OwnerOnlySince == "" && sealsTo != "" {
		pendingState.OwnerOnlySince = time.Now().UTC().Format(time.RFC3339)
		pendingState.SealedTo = sealsTo
	}
	// An archive written through a file names its sections' digests only once
	// they are written, so the chain's state is worked out then (onceSealed,
	// below).
	chainIsNamedOnceSealed := apart && !standalone
	if !chainIsNamedOnceSealed {
		if err := UpdateDeltaStateAfterBackup(&pendingState, fullBundle, snapshotType, compaction); err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
	}

	// The stored configuration, for the two things a scheduled run cannot be
	// told at the moment it happens: who may open an archive, and who holds a
	// share of the recovery.
	storedCfg, cerr := s.ConfigStore.LoadConfig()
	if cerr != nil {
		recordFailure(opts.Tiers, cerr, time.Since(start))
		return nil, cerr
	}

	// Recipients configured once, at pairing, are what let a scheduled backup
	// run unattended: nobody is present to type a phrase at 3am, and an agent
	// that had to store one to keep working would defeat the point.
	sealTo, sealOwnerBytes, err := s.sealRecipientsWithOwnerBytes()
	if err != nil {
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}

	// An Identity Agent with an owner and no key to seal to would send its
	// destinations archives its own seed opens. It sends nothing instead.
	if len(sealTo) == 0 && !standalone && s.ownedWithNoSealKey() {
		err := ErrOwnerGaveNoSealKey
		log.Printf("[backup] not sent to any destination: %v", err)
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}

	// An owned machine seals what goes to a destination to its owners only.
	// Its own root seed is not a way in (ADR-029: the machine cannot reopen
	// its own archives), so a destination, whoever chose it, holds only what
	// nothing but an owner's key opens, as any holder does (ADR-039). Such an
	// archive cannot be reopened here, so it is checked at creation with its
	// content key before that key is wiped (checkAtCreation). A copy written
	// to this device only is not affected.
	if len(sealTo) > 0 && !standalone {
		mnemonic, seedB64 = "", ""
	}

	var seedBytes []byte
	if seedB64 != "" {
		if seedBytes, err = DecodeB64(seedB64); err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, fmt.Errorf("root seed is not valid base64: %w", err)
		}
	}

	// An archive outside the chain names no chain state in its header: the one
	// it would name is never saved.
	chainDigest := pendingState.ChainDigestQB64
	if standalone {
		chainDigest = ""
	}

	req := ExportRequest{
		Mnemonic:             mnemonic,
		BIP39Seed:            seedBytes,
		Passphrase:           passphrase,
		Tiers:                opts.Tiers,
		SnapshotType:         snapshotType,
		Bundle:               archiveBundle,
		ExternalPointers:     pointers,
		DeltaStateDigestQB64: chainDigest,
		SealToPublicKeys:     sealTo,
		SealToOwnerBytes:     sealOwnerBytes,
		ArchiveSigner:        s.ArchiveSigner,
		// Who holds a share, as this identity chose. A scheduled backup runs
		// with nobody present, so the stored choice is the only way it reaches
		// an archive — passing it per-export would mean shares existed only
		// when somebody was watching.
		Split: storedCfg.Split,
	}
	if chainIsNamedOnceSealed {
		req.onceSealed = func(written []SectionMeta) (string, error) {
			recorded := whatIsRecordedOfEachSection(first, picked, written)
			if err := advanceDeltaState(&pendingState, recorded, snapshotType, compaction); err != nil {
				return "", err
			}
			return pendingState.ChainDigestQB64, nil
		}
	}
	var made *ExportResult
	switch {
	case apart:
		made, err = collector.createArchiveApart(opts, req, picked)
	case onDisk:
		made, err = collector.createArchiveOnDisk(destPath, opts, req)
	default:
		made, err = collector.CreateArchive(opts, req)
	}
	if err != nil {
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}
	made.messagingKeysLeftOut = collector.MessagingKeysLeftOut
	if lacks := made.messagingKeysLeftOut; lacks != nil && *lacks {
		s.keepTheCopyThatHoldsTheMessagingKeys(filepath.Base(destPath))
	} else if lacks != nil {
		s.letTheCopyThatHeldTheMessagingKeysGo(false)
	}
	// An archive written to a file and not put in place by the end of this
	// run is removed, whatever ended it; and so is one made to be carried
	// away, unless it is answered, when it is its caller's to remove. One
	// made for the destinations has been sent to them by then.
	defer func() {
		p := recover()
		if p != nil {
			// Nothing is handed to anybody, so nothing is kept.
			err = itDidNotReturn
		}
		defer func() {
			if p != nil {
				panic(p)
			}
		}()
		if made.onDisk != "" {
			os.Remove(made.onDisk)
		}
		if made.apart != nil && (err != nil || !standalone) {
			made.apart.remove()
			made.apart = nil
		}
	}()
	result = made

	// Opened before it counts. This runs BEFORE the archive is written or
	// pushed anywhere, so a bad archive is never delivered to a destination
	// and never recorded as a success. See verifyArchiveOpens.
	if verr := verifyArchiveOpens(result, ExportRequest{
		Mnemonic:   mnemonic,
		BIP39Seed:  seedBytes,
		Passphrase: passphrase,
	}, archiveBundle); verr != nil {
		if errors.Is(verr, ErrNoKeyToVerifyWith) && result.VerifiedAtCreation {
			// Nothing here reopens it. It was checked with its content key
			// before that key was wiped (checkAtCreation), which shows it
			// holds what was collected. That is not called verified: this
			// machine cannot open its own backups, so it does not say it
			// did. Its status waits for an owner's device to open one.
			log.Printf("[backup] archive written and checked at creation; it is its owners' to open")
		} else if errors.Is(verr, ErrNoKeyToVerifyWith) {
			// Kept, and honestly labelled. See ErrNoKeyToVerifyWith.
			log.Printf("[backup] archive kept UNVERIFIED: %v", verr)
		} else {
			err := fmt.Errorf("backup failed verification and was not kept: %w", verr)
			log.Printf("[backup] VERIFICATION FAILED: %v", verr)
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
	} else if s.isAPersonsDeviceWhoseSeedMakesItsKey() {
		// It reopened, on a person's device whose stored seed makes the
		// identity's key: the seed is the one the recovery words produce, so
		// a fresh device given the words opens this archive too.
		result.VerifiedAt = time.Now().UTC().Format(time.RFC3339)
		result.VerifiedBy = VerifiedByThisDeviceKey
	} else {
		// It reopened with a key this device holds, which on anything but a
		// person's device is not a key somebody can bring to another one. It
		// is kept, and not called verified.
		log.Printf("[backup] archive reopened here and kept; it is not recorded as verified, " +
			"since this is not a person's device whose root seed makes its identity's key")
	}

	if destPath != "" {
		if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
		// Whole or not there: a copy cut short must never stand at the name
		// of a copy.
		place := func() error { return writeAnArchiveWholeFrom(destPath, result.toSend()) }
		if onDisk {
			place = func() error { return placeTheArchive(result, destPath) }
		}
		if err := place(); err != nil {
			recordFailure(opts.Tiers, err, time.Since(start))
			return nil, err
		}
	}

	// An archive outside the chain stops here. It goes to no destination, so
	// the chain and its timers stay based on what the destinations hold and
	// the scheduler alone decides what they receive. Nor is it recorded as
	// this machine's backup.
	if standalone {
		return result, nil
	}

	// The last check before anything leaves: on an owned machine the header
	// of the bytes about to be sent must show only owners' sealed keys.
	if err := mayLeaveAnOwnedMachine(len(sealTo) > 0, theFinishedArchive(result), s.ArchiveSigner); err != nil {
		log.Printf("[backup] not sent to any destination: %v", err)
		recordFailure(opts.Tiers, err, time.Since(start))
		return nil, err
	}

	// A destination this agent already has. Done here rather than at pairing
	// time so an agent paired before backup existed still gets one, and so a
	// person never has to know these are two separate things to set up.
	if n, aerr := s.AdoptPairedMachinesAsDestinations(); aerr != nil {
		log.Printf("[backup] could not check for paired machines to back up to: %v", aerr)
	} else if n > 0 {
		log.Printf("[backup] added %d paired machine(s) as backup destinations", n)
	}

	// From here on this Identity Agent's archives are signed by its identity,
	// recorded before anything is sent, so a destination's complete archive
	// is never recorded as older than the moment it is compared with.
	if err := s.noteThatArchivesAreSigned(); err != nil {
		log.Printf("[backup] could not record that archives are signed from now: %v", err)
	}

	cfg, _ := s.ConfigStore.LoadConfig()
	destIDs := s.pushToDestinations(cfg, result)
	// Every destination has been tried, so the file the archive waited in is
	// removed now, before the run is recorded.
	if made.apart != nil {
		made.apart.remove()
		made.apart = nil
	}

	// Did it reach anywhere that outlives this machine? Recorded separately
	// from "the backup ran", because they are different facts and only one of
	// them is worth telling somebody they are safe on.
	survived := false
	for _, id := range destIDs {
		for _, d := range cfg.Destinations {
			if d.ID == id && ReachOf(d, s.DataDir) != ReachThisDeviceOnly {
				survived = true
			}
		}
	}
	if !survived {
		log.Printf("[backup] WARNING: this archive reached nowhere that survives losing this device")
	}

	if err := s.ConfigStore.SaveDeltaState(pendingState); err != nil {
		log.Printf("[backup] failed to persist delta state: %v", err)
	}

	// That it ended is on the disk before the run is recorded, so whoever
	// sees the record sees a run that has finished writing.
	ended(nil)
	s.recordSuccess(opts.Tiers, result.Size, destIDs, time.Since(start), result.SnapshotType,
		result.VerifiedBy, result.VerifiedAtCreation && result.VerifiedBy == "", survived, result.Manifest.SelfSufficient, result.RecoveryByApproval)
	s.failures = 0
	return result, nil
}

// sealRecipients reads the configured recovery public keys.
//
// A malformed key is fatal rather than skipped. Quietly dropping one would
// produce an archive the owner believes they can open and cannot, and that is
// only discovered on the day it matters.
func (s *Service) sealRecipients() ([][]byte, error) {
	keys, _, err := s.sealRecipientsWithOwnerBytes()
	return keys, err
}

// sealRecipientsWithOwnerBytes is sealRecipients and, beside each key, its
// owner identity's bytes (nil where it has none).
func (s *Service) sealRecipientsWithOwnerBytes() ([][]byte, [][]byte, error) {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return nil, nil, nil // no config yet is not an error; it just means no recipients
	}
	var keys [][]byte
	for i, encoded := range cfg.SealToPublicKeysB64 {
		raw, err := DecodeB64(encoded)
		if err != nil {
			return nil, nil, fmt.Errorf("recovery public key %d is not valid base64: %w", i, err)
		}
		if len(raw) != X25519KeyLen {
			return nil, nil, fmt.Errorf("recovery public key %d must be %d bytes, got %d", i, X25519KeyLen, len(raw))
		}
		keys = append(keys, raw)
	}
	if err := CheckSealOwnerBytes(cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64); err != nil {
		return nil, nil, err
	}
	var ownerBytes [][]byte
	for _, b64 := range cfg.SealToOwnerBytesB64 {
		var b []byte
		if b64 != "" {
			b, _ = ReadOwnerBytes(b64)
		}
		ownerBytes = append(ownerBytes, b)
	}
	return keys, ownerBytes, nil
}

// pushToDestinations delivers the archive and reports where it actually landed.
//
// Every failure here used to be discarded — a local path that could not be
// written and a paired machine that was unreachable both returned silently, and
// the run was still recorded as a success with a shorter list. A backup that
// reached nowhere was indistinguishable from one that reached everywhere.
// readyToRetryFull rate-limits the full-archive retry for a failing destination.
//
// A destination that holds no full archive should get one, but one that
// cannot be reached must not turn every backup on this agent into a full
// archive, for every destination. So it is measured from when a complete
// archive was last tried there (Destination.LastFullTriedAt), not from when
// the destination last worked: once a day repairs a destination that comes
// back, and costs one archive a day for one that does not, however long it
// stays away. A time that far ahead was written under a clock since put
// back, and is old too. A record with no such time is from before it was
// kept, or of a destination that was never tried: it is tried, which writes
// one.
func readyToRetryFull(d Destination, now time.Time) bool {
	if d.LastFullTriedAt == "" {
		return true
	}
	t, err := time.Parse(time.RFC3339, d.LastFullTriedAt)
	if err != nil {
		return true
	}
	return now.Sub(t).Abs() >= aFailingDestinationIsTriedWithACompleteArchiveEvery
}

// aFailingDestinationIsTriedWithACompleteArchiveEvery is how often a
// destination that goes on failing makes a run a complete archive.
const aFailingDestinationIsTriedWithACompleteArchiveEvery = 24 * time.Hour

// ownAID is the identity these archives belong to.
//
// A destination files by identity, so an archive that cannot say whose it is
// cannot be stored safely anywhere that holds more than one.
func (s *Service) ownAID() string {
	if s.Store == nil {
		return ""
	}
	identity, err := s.Store.GetIdentity()
	if err != nil || identity == nil {
		return ""
	}
	return identity.AID
}

func (s *Service) pushToDestinations(cfg Config, result *ExportResult) []string {
	destIDs := []string{}
	for _, d := range cfg.Destinations {
		if !d.Enabled {
			continue
		}
		var err error
		switch d.Type {
		case DestLocalPath:
			err = s.pushLocalDestination(d, result)
		case DestPairedAgent:
			if err = s.aMachineNamedNotAnchored(d.PairedURL); err == nil {
				err = s.Pusher.Push(d.PairedURL, s.ownAID(), result.toSend())
			}
		case DestCloudUser:
			err = s.pushCloudDestination(d, result)
		case DestCloudHosted:
			err = fmt.Errorf("cloud_hosted is a commercial service and is not available here")
		default:
			err = fmt.Errorf("unrecognised destination type %q", d.Type)
		}

		if err != nil {
			log.Printf("[backup] destination %s (%s) FAILED: %v", d.ID, d.Type, err)
			s.noteDestinationResult(d.ID, err, int64(result.Size), result.SnapshotType == SnapshotFull)
			continue
		}
		s.noteDestinationResult(d.ID, nil, int64(result.Size), result.SnapshotType == SnapshotFull)
		destIDs = append(destIDs, d.ID)
	}
	return destIDs
}

// aMachineNamedNotAnchored refuses to send a backup to a machine this
// device recorded as founded and never checked and anchored (ADR-087
// decision 14). A destination this device founded nothing at, such as a
// peer that holds archives for others, is not a machine of its own and is
// not judged here.
func (s *Service) aMachineNamedNotAnchored(url string) error {
	if s.Store == nil {
		return nil
	}
	agents, err := s.Store.ListAdoptedAgents()
	if err != nil {
		return err
	}
	for _, a := range agents {
		if a.URL == url && a.Standing == "" {
			return fmt.Errorf("the machine at %s is named and not anchored by its owner identity, so no backup is sent to it", url)
		}
	}
	return nil
}

func (s *Service) pushCloudDestination(dest Destination, result *ExportResult) error {
	if s.CredentialStore == nil {
		return fmt.Errorf("credential store unavailable")
	}
	creds, err := s.CredentialStore.Load(dest.CredentialID)
	if err != nil {
		return err
	}
	backend, err := remoteBackendFactory(dest, creds)
	if err != nil {
		return err
	}
	dest = s.withOwnPrefix(dest)
	key := remote.ArchiveObjectKey(toRemoteDestination(dest), result.SnapshotType)
	return backend.Push(context.Background(), key, result.toSend())
}

// PullLatestArchive downloads the newest encrypted .iab from a user-managed
// destination into memory. A restore uses PullLatestArchiveTo instead, which
// never holds the archive.
func (s *Service) PullLatestArchive(dest Destination) ([]byte, string, error) {
	var buf bytes.Buffer
	key, err := s.PullLatestArchiveTo(dest, &buf)
	if err != nil {
		return nil, "", err
	}
	return buf.Bytes(), key, nil
}

// PullLatestArchiveToFile streams the newest archive from a destination to a
// file in a private working directory of this agent's, and returns where it is.
// Neither the archive nor a base64 copy of it is ever held in memory, which is
// what a phone cannot afford for an archive of a gigabyte.
//
// The directory is one of this agent's own working directories (RestoringPrefix),
// so a backup never carries it and a start of the core sweeps it if the caller
// dies. done removes it; call it when the file has been read.
func (s *Service) PullLatestArchiveToFile(dest Destination) (path, key string, size int64, done func(), err error) {
	dir, err := os.MkdirTemp(s.DataDir, RestoringPrefix+"fetch-")
	if err != nil {
		return "", "", 0, nil, fmt.Errorf("make room for the archive: %w", err)
	}
	InUse(dir)
	done = func() {
		NoLongerInUse(dir)
		os.RemoveAll(dir)
	}
	path = filepath.Join(dir, "archive.iab")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		done()
		return "", "", 0, nil, err
	}
	key, err = s.PullLatestArchiveTo(dest, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		done()
		return "", "", 0, nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		done()
		return "", "", 0, nil, err
	}
	return path, key, info.Size(), done, nil
}

// archiveStreamer is a backend that can hand an archive to a writer as it
// arrives, so a large one is never held whole. Those that cannot fall back to
// Pull.
type archiveStreamer interface {
	PullTo(ctx context.Context, objectKey string, w io.Writer) error
}

// PullLatestArchiveTo streams the newest encrypted .iab from a user-managed
// destination to w and returns its object key. On an error, whatever reached w
// is not an archive and must be thrown away.
func (s *Service) PullLatestArchiveTo(dest Destination, w io.Writer) (string, error) {
	if dest.Type != DestCloudUser {
		return "", fmt.Errorf("pull only supported for cloud_user_managed destinations")
	}
	if s.CredentialStore == nil {
		return "", fmt.Errorf("credential store unavailable")
	}
	creds, err := s.CredentialStore.Load(dest.CredentialID)
	if err != nil {
		return "", err
	}
	backend, err := remoteBackendFactory(dest, creds)
	if err != nil {
		return "", err
	}
	dest = s.withOwnPrefix(dest)
	ctx := context.Background()
	if dest.CloudProvider == GoogleProviderName && dest.CloudPrefix == "" {
		keys, err := backend.List(ctx, "")
		if err != nil {
			return "", err
		}
		if err := onlyOneArchiveOwner(keys); err != nil {
			return "", err
		}
	}
	key, err := remote.LatestArchiveKey(ctx, backend, dest.CloudPrefix)
	if err != nil {
		return "", err
	}
	if st, ok := backend.(archiveStreamer); ok {
		return key, st.PullTo(ctx, key, w)
	}
	data, err := backend.Pull(ctx, key)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(data); err != nil {
		return "", err
	}
	return key, nil
}

// SaveDestinationCredentials stores encrypted remote credentials and returns the credential ID.
func (s *Service) SaveDestinationCredentials(creds RemoteCredentialSecrets) (string, error) {
	if s.CredentialStore == nil {
		return "", fmt.Errorf("credential store unavailable")
	}
	id := uuid.New().String()
	return id, s.CredentialStore.Save(id, creds)
}

func (s *Service) recordSuccess(tiers []string, size int, dests []string, dur time.Duration, snapshotType string, verifiedBy string, checkedAtCreation, survived, selfSufficient bool, byApproval string) {
	if snapshotType == "" {
		snapshotType = SnapshotFull
	}
	_ = s.ConfigStore.AppendHistory(HistoryEntry{
		ID:                 uuid.New().String(),
		Timestamp:          time.Now().UTC().Format(time.RFC3339),
		Tiers:              tiers,
		SizeBytes:          size,
		SnapshotType:       snapshotType,
		Success:            true,
		DurationMs:         dur.Milliseconds(),
		Destinations:       dests,
		Verified:           verifiedBy != "",
		VerifiedBy:         verifiedBy,
		CheckedAtCreation:  checkedAtCreation,
		OffDevice:          survived,
		SelfSufficient:     selfSufficient,
		RecoveryByApproval: byApproval,
	})
}

func (s *Service) recordFailure(tiers []string, err error, dur time.Duration) {
	s.failures++
	_ = s.ConfigStore.AppendHistory(HistoryEntry{
		ID:         uuid.New().String(),
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Tiers:      tiers,
		Success:    false,
		DurationMs: dur.Milliseconds(),
		Error:      err.Error(),
	})
}

// Status returns current backup health.
func (s *Service) Status() (StatusResponse, error) {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return StatusResponse{}, err
	}
	hist, err := s.ConfigStore.LoadHistory()
	if err != nil {
		return StatusResponse{}, err
	}
	// What status may say depends on the kind of device
	// (what_a_backup_status_may_say.go). Only a person's device whose seed
	// makes its identity's key counts a run it reopened as verified. Every
	// other device shows no run as verified, whatever an earlier build
	// recorded.
	owned := s.sealsToAnOwner(cfg) || (s.HasAnOwner != nil && s.HasAnOwner())
	if owned || !s.isAPersonsDeviceWhoseSeedMakesItsKey() {
		hist = withNoRunVerified(hist)
	}
	status := s.ConfigStore.BuildStatus(cfg, hist, s.failures)
	if owned && status.LastBackupAt != "" {
		// An Identity Agent with owners cannot open its own backups: what it
		// says is whether an owner's device has opened one.
		status.OwnersCheck = &OwnersCheck{State: WrittenNotYetOpenedByAnOwner}
		if cfg.OpenedByAnOwnerAt != "" {
			status.OwnersCheck = &OwnersCheck{State: VerifiedByAnOwner, At: cfg.OpenedByAnOwnerAt}
			status.LastVerifiedAt, status.VerifiedBy = cfg.OpenedByAnOwnerAt, VerifiedByAnOwnersDevice
			status.Health = healthFrom(BackupFacts{LastBackupAt: status.LastBackupAt,
				LastVerifiedAt: status.LastVerifiedAt, LastOffDeviceAt: status.LastOffDeviceAt,
				LocalDisaster: status.LocalDisaster}, s.failures, ownersCheckIsStaleAfter)
		}
	}
	if len(cfg.SealToPublicKeysB64) == 0 && s.ownedWithNoSealKey() {
		status.Protection = ErrOwnerGaveNoSealKey.Error()
	}
	status.LastCopyOnDeviceAt = NewestExportAt(filepath.Join(s.DataDir, "exports"))
	if stands, err := s.HowTheCopyOnThisDeviceStands(); err == nil {
		status.MustHold, status.CopyOnDeviceIsBehind = stands.MustHold, stands.IsBehind
	} else {
		// Not known is not "up to date": with no marker a front end makes a
		// new copy before it hands one over.
		log.Printf("[backup] what a copy must hold could not be read: %v", err)
	}
	status.NotBackedUp = s.notBackedUp(cfg)
	status.SetAgainAfterRestore = SetAgainAfterRestore(cfg)
	stand := s.howBackupsStand()
	status.OwnersCopy, status.CopyOnDeviceHasNoRoom = stand.OwnersCopy, stand.NoRoom
	status.DidNotFinish = s.WhatDidNotFinish()
	return status, nil
}

// SaveConfig persists configuration.
func (s *Service) SaveConfig(cfg Config) error {
	return s.ConfigStore.SaveConfig(cfg)
}

// ChangeConfig changes part of the configuration (ConfigStore.ChangeConfig).
func (s *Service) ChangeConfig(change func(*Config) error) error {
	return s.ConfigStore.ChangeConfig(change)
}

// LoadConfig returns current configuration.
func (s *Service) LoadConfig() (Config, error) {
	return s.ConfigStore.LoadConfig()
}

// ReceiveArchive stores an opaque archive on a backup-only device (ACT2 boundary).
func (s *Service) ReceiveArchive(identityAID string, data []byte) (string, error) {
	return s.ReceiveArchiveFrom(identityAID, int64(len(data)), bytes.NewReader(data))
}

// ReceiveArchiveFrom is ReceiveArchive for an archive that is still arriving. It
// goes into a file a piece at a time, so its size costs no memory, and gets its
// name only once archive has ended without an error. size is what is expected,
// or 0 when that is not known.
func (s *Service) ReceiveArchiveFrom(identityAID string, size int64, archive io.Reader) (string, error) {
	// Whether this machine will hold this at all, before a byte is written.
	//
	// This route is PUBLIC, so "the caller" is any host that can open a
	// connection. It used to write whatever it was given to a directory named
	// after whatever the caller claimed, which made the caller the author of
	// both the bytes and the path.
	cfg, cerr := s.ConfigStore.LoadConfig()
	if cerr != nil {
		return "", cerr
	}
	held, _ := s.ListReceived(identityAID)
	if err := cfg.Offer.MayAccept(identityAID, len(held) > 0); err != nil {
		return "", err
	}

	dir := filepath.Join(s.DataDir, "backup_receive", identityAID)
	if err := cfg.Offer.RoomFor(s.DataDir, size); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return "", err
	}
	// Named to the second, plus a counter, because two archives CAN arrive
	// inside one second and the timestamp alone silently overwrote the first.
	//
	// The name is CLAIMED by the write itself rather than by checking whether
	// it exists and then writing it. A stat-then-write leaves a window in which
	// two concurrent pushes both see the name free, both take it, and both
	// write the same file — and since the route is public and the name is a
	// predictable timestamp, that window can be aimed at. The result there is
	// worse than a lost archive: two interleaved writes leave one file with
	// parts of both under a name that looks like a complete archive.
	//
	// Each push goes to its own temporary, is flushed, and atomicfile.Place
	// links it to the name only if the name is free, so a push that loses the
	// race moves on to the next name, and a transfer that dies partway leaves
	// nothing under any name that looks restorable.
	base := time.Now().UTC().Format("20060102-150405")
	tmp, err := atomicfile.TempFrom(filepath.Join(dir, base+archiveSuffix),
		&whileThereIsRoom{r: archive, offer: cfg.Offer, dir: s.DataDir}, 0600)
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp)
	for n := 0; ; n++ {
		path := filepath.Join(dir, base+archiveSuffix)
		if n > 0 {
			path = filepath.Join(dir, fmt.Sprintf("%s-%d%s", base, n, archiveSuffix))
		}
		err := atomicfile.Place(tmp, path)
		if err == nil {
			return path, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			// Anything other than "taken" is a real failure. An earlier
			// version treated every error as "taken" and retried forever, so a
			// directory that could not be read span on a public route.
			return "", err
		}
		if n > 10000 {
			return "", fmt.Errorf("could not find a free name for this archive")
		}
	}
}

// AdoptArchivesFiledUnderNoIdentity moves archives that were stored before a
// push had to say who it was from.
//
// A push with an empty identifier used to produce a path that collapsed to the
// receive directory itself, so those archives sit loose in backup_receive/
// rather than in a per-identity directory under it. Held() only looks at
// directories and the listing route cannot be called with an empty identifier,
// so they are on disk and reachable by nothing — an off-site copy somebody is
// relying on, invisible to every screen and every recovery path.
//
// They cannot be attributed: the sender is exactly the thing that was missing.
// So they are moved somewhere a person can see them and decide, rather than
// deleted, and rather than left where nothing looks.
func (s *Service) AdoptArchivesFiledUnderNoIdentity() (int, error) {
	root := filepath.Join(s.DataDir, "backup_receive")
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	moved := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), archiveSuffix) {
			continue
		}
		dest := filepath.Join(root, unattributed)
		if err := os.MkdirAll(dest, 0755); err != nil {
			return moved, err
		}
		if err := os.Rename(filepath.Join(root, e.Name()), filepath.Join(dest, e.Name())); err != nil {
			return moved, err
		}
		moved++
	}
	if moved > 0 {
		log.Printf("[backup] moved %d archive(s) that did not say which identity they belong to "+
			"into %s, where they can at least be seen", moved, unattributed)
	}
	return moved, nil
}

// ListReceived returns opaque archive paths for a paired identity (no decrypt).
func (s *Service) ListReceived(identityAID string) ([]string, error) {
	dir := filepath.Join(s.DataDir, "backup_receive", identityAID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return []string{}, nil
		}
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		// Only finished archives. A ".partial" left by a transfer that died
		// sorts AFTER the archive it was going to replace, and recovery takes
		// the last entry — so an aborted push became the file somebody restored
		// from. Writing aside and renaming is pointless if the reader picks up
		// the aside copy.
		if e.IsDir() || !strings.HasSuffix(e.Name(), archiveSuffix) {
			continue
		}
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	sort.Strings(paths)
	return paths, nil
}

// withOwnPrefix files a Drive destination's archives under this identity even
// when the destination was made before the identity existed, which is what
// signing in on a machine being restored is. Left at the Drive root, the next
// backup would sit beside the old machine's archives under another name and
// look like a second identity.
func (s *Service) withOwnPrefix(dest Destination) Destination {
	if dest.CloudProvider == GoogleProviderName && dest.CloudPrefix == "" {
		dest.CloudPrefix = s.ownAID()
	}
	return dest
}

// noteThatArchivesAreSigned records, once, when this Identity Agent's
// archives began to be signed by its identity.
func (s *Service) noteThatArchivesAreSigned() error {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil || cfg.ArchivesSignedSince != "" {
		return err
	}
	return s.ConfigStore.ChangeConfig(func(cfg *Config) error {
		cfg.ArchivesSignedSince = time.Now().UTC().Format(time.RFC3339)
		return nil
	})
}

// OwesItsDestinationsASignedArchive reports whether a destination that is
// turned on holds no complete archive made since this Identity Agent's
// archives were signed by its identity, so that the next run, which is made
// complete for it, is worth asking for now and not at the next timer. It is
// what an Identity Agent asks at its first start after the update that began
// signing.
func (s *Service) OwesItsDestinationsASignedArchive() bool {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil || !cfg.Enabled {
		return false
	}
	for _, d := range cfg.Destinations {
		if d.Enabled && d.LastFullAt != "" && cfg.madeBeforeArchivesWereSigned(d.LastFullAt) {
			return true
		}
	}
	return false
}
