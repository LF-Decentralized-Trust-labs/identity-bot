package recovery

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/atomicfile"
	"identity-agent-core/authprovider"
	"identity-agent-core/internal/boundedread"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/foundingproof"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"

	"github.com/google/uuid"
)

// RetrieveSource identifies where a recovery archive is fetched from.
type RetrieveSource string

const (
	SourceBackupOnlyDevice RetrieveSource = "backup_only_device"
	SourceLocalFile        RetrieveSource = "local_file"
	SourceCloud            RetrieveSource = "cloud"
)

// SessionState tracks an in-progress recovery workflow.
type SessionState string

const (
	SessionVerified  SessionState = "verified"
	SessionPending   SessionState = "pending_cancel_window"
	SessionRotated   SessionState = "rotation_complete"
	SessionActivated SessionState = "activated"
	// SessionFailed is a recovery that ended with nothing of it written here,
	// or, onto a device that held the identity already, one that failed. One
	// that failed after it began writing and can be put back stays
	// SessionActivating, with Session.Error.
	SessionFailed SessionState = "failed"
	// SessionCancelled is a recovery somebody stopped during its window, which
	// is what the window is for.
	SessionCancelled SessionState = "cancelled"
	// SessionActivating is a recovery being activated: written to disk before
	// the import begins, with each stage it reaches (Session.Stage).
	SessionActivating SessionState = "activating"
)

// Session is a recovery workflow instance.
type Session struct {
	ID            string        `json:"id"`
	State         SessionState  `json:"state"`
	IdentityAID   string        `json:"identity_aid,omitempty"`
	StartedAt     string        `json:"started_at"`
	CompleteAfter string        `json:"complete_after"`
	CancelWindow  string        `json:"cancel_window"`
	AssuranceBand AssuranceBand `json:"assurance_band"`
	RotationDone  bool          `json:"rotation_done"`

	// CanFinishNow is whether this recovery may be activated now, read on
	// this Identity Agent's clock; otherwise it may be after CompleteAfter.
	// With no wait chosen (RestoreWait) it may be as soon as it is started.
	CanFinishNow bool `json:"can_finish_now"`

	// ArchiveCreatedAt and Warnings are as in VerifyResponse.
	ArchiveCreatedAt string   `json:"archive_created_at,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
	// DuressApprovals are the trusted contacts who have confirmed this
	// recovery should proceed, when the identity asks for them.
	DuressApprovals []string               `json:"duress_approvals,omitempty"`
	PairwiseChecks  []PairwiseVerification `json:"pairwise_checks,omitempty"`
	// PairwiseUnchecked: see VerifyResponse.
	PairwiseUnchecked []PairwiseNotChecked `json:"pairwise_unchecked,omitempty"`
	// PairwiseNotReproduced: see VerifyResponse.
	PairwiseNotReproduced []PairwiseNotChecked   `json:"pairwise_not_reproduced,omitempty"`
	ManifestSummary       map[string]interface{} `json:"manifest_summary,omitempty"`
	Error                 string                 `json:"error,omitempty"`
	// ContactLogsKept is how many contact logs in the restored backup were not
	// put back because this machine already held a verified log for that
	// contact which the backup's does not carry on from. Set when the recovery
	// is activated.
	ContactLogsKept int `json:"contact_logs_kept,omitempty"`
	// Stage is how far an activation has got: "" before the import,
	// StageWritten once the archive is restored, StageRotated once the
	// recovery rotation is made (or not made here, where the app holds the
	// key). An activation resumes from it.
	Stage string `json:"stage,omitempty"`
	// ArchiveEvents is how many events of the identity's log the archive
	// carried, so a resumed activation can tell whether its rotation was made.
	ArchiveEvents int `json:"archive_events,omitempty"`
	// Waiting is why an activation is waiting, or was refused, while it is.
	Waiting string `json:"waiting,omitempty"`
	// WaitingFor is what it waits on, and Duplicity what refused it, with the
	// fields a screen needs.
	WaitingFor *WaitingForWitnesses `json:"waiting_for,omitempty"`
	Duplicity  *Duplicity           `json:"duplicity,omitempty"`
	// WitnessedBeyondBackup is what the witnessed log held beyond the
	// backup's, installed as the identity's key history.
	WitnessedBeyondBackup *BeyondBackup `json:"witnessed_beyond_backup,omitempty"`
	// FreshMachine is that this machine held no identity and no root seed
	// when the import began: only then may the restore be abandoned.
	FreshMachine bool `json:"fresh_machine,omitempty"`
	// RotateFrom is the digest of the tip the restore's rotation is made
	// from, written before it is made.
	RotateFrom string `json:"rotate_from,omitempty"`
	// ApprovedTip is, for a restore by an owner's approval, the digest of the
	// tip of the identity's witnessed log the owner approved. The recovery
	// rotation is made from that tip and no other.
	ApprovedTip string `json:"approved_tip,omitempty"`
	// AwaitingOwners is the recovery rotation this machine made and signed,
	// held until the identity's owners sign it too.
	AwaitingOwners *AwaitingOwners `json:"awaiting_owners,omitempty"`
	// PuttingBack is, for a restore being ended, the code it was refused or
	// abandoned with, written before anything is put back. A session so marked
	// is never carried on: a restart finishes putting it back.
	PuttingBack string `json:"putting_back,omitempty"`
}

// VerifyRequest opens and validates an archive without persisting state.
type VerifyRequest struct {
	ArchiveB64 string `json:"archive_b64,omitempty"`
	// ArchiveRef names an archive this agent fetched from a destination, in
	// place of ArchiveB64.
	ArchiveRef string `json:"archive_ref,omitempty"`
	// ArchiveName is the name the archive had where it was kept, as Retrieve
	// reported it, for an archive given as ArchiveB64. It is only compared with
	// what the archive says of itself; nothing is trusted from it.
	ArchiveName string `json:"archive_name,omitempty"`
	Mnemonic    string `json:"mnemonic"`
	Passphrase  string `json:"passphrase,omitempty"`
	// SharesB64 is what the holders returned, keyed by holder id, for an
	// archive that needs them.
	SharesB64 map[string]string `json:"shares_b64,omitempty"`
}

// VerifyResponse is returned from the verify endpoint.
type VerifyResponse struct {
	Valid       bool   `json:"valid"`
	IdentityAID string `json:"identity_aid,omitempty"`
	// ArchiveCreatedAt is when the archive says it was made, read from inside
	// it once it has been proved authentic. The name it was stored under is
	// not to be believed; this is.
	ArchiveCreatedAt string `json:"archive_created_at,omitempty"`
	// Warnings are things to tell the person before they go on: an archive that
	// is older than one this device has seen, or named as newer than it is.
	Warnings       []string               `json:"warnings,omitempty"`
	SectionCount   int                    `json:"section_count"`
	PairwiseChecks []PairwiseVerification `json:"pairwise_checks,omitempty"`
	// PairwiseUnchecked are the contacts whose pairwise identity could not be
	// checked, and why. Never counted among the checks.
	PairwiseUnchecked []PairwiseNotChecked `json:"pairwise_unchecked,omitempty"`
	// PairwiseNotReproduced are the contacts whose pairwise identity the
	// archive's root seed makes differently, and why. They do not refuse the
	// restore.
	PairwiseNotReproduced []PairwiseNotChecked `json:"pairwise_not_reproduced,omitempty"`
}

// StartRequest begins a gated recovery session after successful verify.
type StartRequest struct {
	ArchiveB64 string `json:"archive_b64,omitempty"`
	ArchiveRef string `json:"archive_ref,omitempty"`
	// ArchiveName: see VerifyRequest.
	ArchiveName string            `json:"archive_name,omitempty"`
	Mnemonic    string            `json:"mnemonic"`
	Passphrase  string            `json:"passphrase,omitempty"`
	SharesB64   map[string]string `json:"shares_b64,omitempty"`
}

// RetrieveRequest fetches an opaque archive for recovery.
type RetrieveRequest struct {
	Source      RetrieveSource `json:"source"`
	IdentityAID string         `json:"identity_aid,omitempty"`
	LocalPath   string         `json:"local_path,omitempty"`
	ArchiveName string         `json:"archive_name,omitempty"`
	CloudRef    string         `json:"cloud_ref,omitempty"`
}

// RetrieveResponse returns archive bytes for verify/start.
type RetrieveResponse struct {
	Source     RetrieveSource `json:"source"`
	Path       string         `json:"path,omitempty"`
	ArchiveB64 string         `json:"archive_b64,omitempty"`
	// ArchiveRef stands for an archive too large to send back: the cloud ones.
	// Give it to Verify and Start as archive_ref.
	ArchiveRef string `json:"archive_ref,omitempty"`
	// ArchiveName is the name the archive had where it was found. Give it back
	// to Verify and Start as archive_name so the name can be checked against
	// what the archive says of itself.
	ArchiveName string `json:"archive_name,omitempty"`
	SizeBytes   int    `json:"size_bytes"`
	Message     string `json:"message,omitempty"`
}

// Service orchestrates recovery restore, verify, delay, and rotation gates.
type Service struct {
	DataDir       string
	Store         store.Store
	BackupService *backup.Service
	CancelGate    *CancelWindowGate
	// Authenticator establishes that the person completing a recovery is the
	// person the identity belongs to. The phrase proves control of the
	// identity and unlocks the data; it says nothing about who is holding it.
	//
	// The same provider feeds AuthProvider below, which turns the answer into a
	// waiting period. One question, asked once.
	Authenticator authprovider.Provider
	// RequiredLevel is how well authenticated somebody must be to complete a
	// recovery on this agent.
	//
	// LevelUnknown means the gate is not enforced, which is what an agent with
	// no provider has to do — refusing every recovery because nothing can
	// measure would lock people out of their own identities to protect them
	// from nobody. The waiting period is what stands in for it there, and an
	// unmeasured level already draws the longest one.
	RequiredLevel authprovider.Level
	Rotation      *RotationTracker
	AuthProvider  AuthProviderGate
	// RotateRestored makes the recovery rotation of a restored identity whose
	// key this Identity Agent holds, signed and sent to its witnesses, and
	// answers ErrKeyHeldElsewhere where the key is held by the front end that signs
	// for the identity. Nil leaves the rotation to be recorded before
	// activation, through RecordRotation. Where the identity's owners name its
	// keys, the rotation needs their signatures too: it is held and
	// ErrAwaitingOwners answered until the owners' devices sign it.
	RotateRestored func(identityAID string, with RotateWith) (*RotationResult, error)
	// HoldTheLists is called before a restore, or its put-back, replaces files.
	// It keeps every list this process holds in memory from being used until
	// the function it answers is called, which loads each again from its file:
	// what is made meanwhile waits, and is added to the list loaded. Nil holds
	// nothing.
	HoldTheLists func() (loadAgain func())
	// WhileNoSignInIsSaved runs do while nothing reads or saves the record of
	// who is signed in. Nil runs it as it is.
	WhileNoSignInIsSaved func(do func() error) error
	// GiveTheOwnersTheVolume gives the owners whose seal keys are given a way
	// back into this machine's encrypted volume, as adoption does, and does
	// nothing where there is no such volume. Nil where nothing can. Beside each
	// key, its owner identity's bytes ("" where it has none).
	GiveTheOwnersTheVolume func(sealPublicKeysB64, ownerBytesB64 []string) error
	// CheckWitnessedLog reads the restored identity's log from its witnesses
	// before anything is written (ADR-061 section 10): it answers
	// ErrDuplicitousHistory on duplicity, ErrWaitingForWitnesses where too few
	// witnesses holding the log answer, and otherwise what the witnessed log
	// holds beyond the archive's. A note is what the person is told, such as
	// that the identity names no witnesses. Nil skips it.
	CheckWitnessedLog func(in WitnessCheck) (beyond *BeyondBackup, note string, err error)
	// AdoptWitnessedLog reads the witnessed log again after the import, checks
	// it as CheckWitnessedLog does, and installs what it holds beyond the
	// restored log as the identity's key history, its key generation set to
	// the witnessed tip's. Asked again, it installs nothing twice. Nil skips it.
	AdoptWitnessedLog func(identityAID string) (*BeyondBackup, error)
	// Kind is the declared kind of the device this recovery runs on. It
	// decides which act a restored root seed may be stored by
	// (whichSeedActThisRestoreTakes); undeclared, no restore that carries a
	// root seed is made here.
	Kind devicekind.Kind
	// TheRootSeedChanged is called once a restore has stored the archive's
	// root seed, so whatever the process holds that an earlier seed derived
	// is dropped. Nil does nothing.
	TheRootSeedChanged func()
	// KeyIsElsewhere is whether the key of the identity this device holds is
	// held by the front end that signs for it, so a recovery finishes with no
	// rotation made here. Nil is never.
	KeyIsElsewhere func() bool
	// SetAsideWhatThisMachinesSeedMade is called by the act that replaces a
	// machine's own seed with a restored one, before the new seed is stored
	// and with the seed lock held: it drops everything the machine's own seed
	// made, keeping apart what a put-back needs and the relay address that is
	// given up once the restore is live. An error leaves the seed as it was.
	// sessionID is the recovery it is for, or empty. Nil drops nothing.
	SetAsideWhatThisMachinesSeedMade func(sessionID string) error
	// TheRestoreIsLive is called once a restore has finished: the witnesses
	// hold its rotation. What was set aside for a put-back is no longer
	// needed, and the replaced seed's relay address is given up. Nil does
	// nothing.
	TheRestoreIsLive func(sessionID string)
	// TheRestoreWasPutBack is called once an abandoned restore has put back
	// what its import replaced, the root seed among it, so what was set aside
	// is taken up again. Nil does nothing.
	TheRestoreWasPutBack func(sessionID string)
	// RotationReceipted sends the identity's log to its witnesses and answers
	// whether they hold the rotation with receipts to their threshold, and why
	// not. Nil counts a rotation done once made.
	RotationReceipted func(identityAID string) (held bool, why string, err error)

	mu       sync.Mutex
	sessions map[string]*sessionRecord
	// activating holds the sessions an activation is running for now.
	activating map[string]bool
	// keyChange is held for as long as a put-back looks at the key log and
	// puts back, and shared by each key change recorded (KeepAKeyChange).
	keyChange sync.RWMutex

	fetchedMu sync.Mutex
	fetched   map[string]*fetchedArchive
}

type sessionRecord struct {
	Session Session
	// Archive is the sealed archive. Ciphertext this agent cannot open on its
	// own, which is why it can be kept for the length of the wait.
	Archive []byte
	// Wrote is what its import wrote that a put-back takes away. Nil until an
	// import begins, and in a session saved before this was recorded.
	Wrote *whatTheRestoreWrote
	// SeedBefore is a fingerprint of the root seed the device had before the import
	// (seedMark), "" for none, and in a session saved before this was recorded. It
	// tells the copy kept of that seed from what damage leaves of one.
	SeedBefore string
	// SeedTaken is that this root seed was taken away on purpose since, as what
	// another recovery wrote was put back, so its copy is not needed.
	SeedTaken bool
	// ends is what ends its put-back, as the last try that failed found it
	// (noteWhatEnds). It is not saved: a start tries again.
	ends whatEndsThePutBack
}

// Neither the recovery phrase nor the decrypted payload is held here.
//
// Both used to be, for the length of the cancel window — a day at minimum, two
// by default. The phrase opens everything and the payload IS everything, so
// keeping either for two days undoes the wait it is kept across. They are
// derived again at activation from the phrase the person supplies then, which
// also re-proves that whoever is completing the recovery is the one who
// started it.

func NewService(dataDir string, st store.Store, backupSvc *backup.Service) *Service {
	// One provider, read for both questions it answers: how well authenticated
	// somebody is, and therefore how long this recovery waits. An agent with no
	// provider configured says so rather than producing a level, and an
	// unmeasured level draws the longest window.
	provider := authprovider.Provider(authprovider.NotConfigured{})
	gate := FromAuthProvider{Provider: provider}
	return &Service{
		DataDir:       dataDir,
		Store:         st,
		BackupService: backupSvc,
		CancelGate:    NewCancelWindowGate(gate),
		Rotation:      NewRotationTracker(),
		AuthProvider:  gate,
		Authenticator: provider,
		// Not enforced until a provider exists. Refusing every recovery on an
		// agent that cannot measure would lock people out of their own
		// identities to protect them from nobody.
		RequiredLevel: authprovider.LevelUnknown,
		sessions:      map[string]*sessionRecord{},
	}
}

// Verify decrypts and integrity-checks an archive, then verifies HD pairwise keys.
func (s *Service) Verify(req VerifyRequest) (*VerifyResponse, error) {
	raw, objectKey, err := s.archiveFrom(req.ArchiveB64, req.ArchiveRef, req.ArchiveName)
	if err != nil {
		return nil, err
	}
	shares, err := decodeShares(req.SharesB64)
	if err != nil {
		return nil, err
	}
	// The words restore their own person's identity only, never onto a
	// machine, and never an identity with owners.
	if err := theWordsAreNotTakenOn(s.Kind); err != nil {
		return nil, err
	}
	payload, err := RestoreFromArchive(raw, OpenRequest{
		Mnemonic:   req.Mnemonic,
		Passphrase: req.Passphrase,
		Shares:     shares,
	})
	if err != nil {
		return nil, err
	}

	// A check answers what a restore here would: this device takes the
	// archive's root seed, and that seed makes its identity's key.
	if err := whyTheWordsDoNotRestoreThis(payload); err != nil {
		return nil, err
	}
	if _, err := s.whichSeedActThisRestoreTakes(payload); err != nil {
		return nil, err
	}
	if err := s.verifyOwnKeyLog(payload); err != nil {
		return nil, err
	}
	pairwise, err := VerifyPairwiseContacts(payload.PairwiseRoot(), payload.Contacts)
	if err != nil {
		return nil, err
	}

	aid := payload.Manifest.IdentityAID
	if payload.Identity != nil && payload.Identity.AID != "" {
		aid = payload.Identity.AID
	}
	madeAt, warnings := s.whenItWasMade(payload.Manifest.CreatedAt, objectKey)
	return &VerifyResponse{
		Valid:                 true,
		ArchiveCreatedAt:      madeAt,
		Warnings:              warnings,
		IdentityAID:           aid,
		SectionCount:          len(payload.Manifest.Sections),
		PairwiseChecks:        pairwise.Checked,
		PairwiseUnchecked:     pairwise.NotChecked,
		PairwiseNotReproduced: pairwise.NotReproduced,
	}, nil
}

// Start creates a recovery session. It may be activated at once, or, where
// this Identity Agent chose to wait (RestoreWait), after an
// assurance-graduated cancel window.
func (s *Service) Start(req StartRequest) (*Session, error) {
	s.mu.Lock()
	err := s.anotherIsUnderWayLocked("", true)
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	raw, objectKey, err := s.archiveFrom(req.ArchiveB64, req.ArchiveRef, req.ArchiveName)
	if err != nil {
		return nil, err
	}
	shares, err := decodeShares(req.SharesB64)
	if err != nil {
		return nil, err
	}
	// The words restore their own person's identity only, never onto a
	// machine, and never an identity with owners.
	if err := theWordsAreNotTakenOn(s.Kind); err != nil {
		return nil, err
	}
	payload, err := RestoreFromArchive(raw, OpenRequest{
		Mnemonic:   req.Mnemonic,
		Passphrase: req.Passphrase,
		Shares:     shares,
	})
	if err != nil {
		return nil, err
	}

	// Whether this device takes the archive's root seed at all is said now,
	// before any wait: the wrong kind of device, or one that holds a root
	// seed the restore does not replace, is told at the start. Asked before
	// the identity's key log is checked against the seed, so a device of
	// the wrong kind is told that, and not that a seed does not fit.
	if err := whyTheWordsDoNotRestoreThis(payload); err != nil {
		return nil, err
	}
	if _, err := s.whichSeedActThisRestoreTakes(payload); err != nil {
		return nil, err
	}
	if err := s.verifyOwnKeyLog(payload); err != nil {
		return nil, err
	}
	pairwise, err := VerifyPairwiseContacts(payload.PairwiseRoot(), payload.Contacts)
	if err != nil {
		return nil, err
	}

	started := time.Now().UTC()
	completeAfter, window, band := s.scheduleFrom(started)
	state := SessionPending
	if window == 0 {
		state = SessionVerified
	}

	id := uuid.New().String()
	// The identity this session is for. Taken from the restored identity when
	// it names one, and from the manifest otherwise — an archive whose identity
	// section carries a blank AID used to blank a perfectly good manifest AID,
	// which then disabled the check in Activate that the phrase must open the
	// same identity this session was started for.
	aid := payload.Manifest.IdentityAID
	if payload.Identity != nil && payload.Identity.AID != "" {
		aid = payload.Identity.AID
	}
	if aid == "" {
		return nil, fmt.Errorf("this archive does not say which identity it belongs to, " +
			"so a recovery from it could not be bound to one")
	}

	madeAt, warnings := s.whenItWasMade(payload.Manifest.CreatedAt, objectKey)
	sess := Session{
		ArchiveCreatedAt:      madeAt,
		Warnings:              warnings,
		ID:                    id,
		State:                 state,
		IdentityAID:           aid,
		StartedAt:             started.Format(time.RFC3339),
		CompleteAfter:         completeAfter.Format(time.RFC3339),
		CancelWindow:          window.String(),
		AssuranceBand:         band,
		PairwiseChecks:        pairwise.Checked,
		PairwiseUnchecked:     pairwise.NotChecked,
		PairwiseNotReproduced: pairwise.NotReproduced,
		ManifestSummary: map[string]interface{}{
			"format_version": payload.Manifest.FormatVersion,
			"tiers":          payload.Manifest.Tiers,
			"snapshot_type":  payload.Manifest.SnapshotType,
			"sections":       len(payload.Manifest.Sections),
		},
	}

	s.mu.Lock()
	rec := &sessionRecord{Session: sess, Archive: raw}
	s.sessions[id] = rec
	s.mu.Unlock()

	// Written down before this returns. A session the caller has been told
	// about and that this agent would lose on the next restart is the defect
	// this whole file exists to fix, so the record has to exist before the id
	// does anywhere else.
	if werr := s.writeSession(rec); werr != nil {
		// The caller is being told this failed, so the agent must not go on
		// holding a session they believe does not exist — and which would
		// vanish at the next restart anyway.
		s.mu.Lock()
		delete(s.sessions, id)
		s.mu.Unlock()
		s.forgetSession(id)
		return nil, fmt.Errorf("could not record this recovery so it survives a restart: %w", werr)
	}

	s.finishedWith(req.ArchiveRef)
	sess = s.withWhenItCanFinish(rec, sess)
	return &sess, nil
}

// GetSession returns the current session state.
func (s *Service) GetSession(id string) (*Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[id]
	if !ok {
		return nil, ErrNoSuchSession
	}
	sess := rec.Session
	// A finished session keeps the state it finished in. This ran
	// unconditionally and overwrote both SessionActivated and SessionFailed
	// with SessionRotated, so a screen polling this after activating could
	// never see that it had worked — and the natural response to that is to
	// activate again.
	switch sess.State {
	case SessionActivated, SessionFailed, SessionActivating:
	default:
		if sess.RotationDone {
			sess.State = SessionRotated
		} else if s.CancelGate.Remaining(parseTime(sess.CompleteAfter)) > 0 {
			sess.State = SessionPending
		}
	}
	sess = s.withWhenItCanFinish(rec, sess)
	return &sess, nil
}

// RecordRotation marks mandatory post-restore rotation complete for a session.
func (s *Service) RecordRotation(sessionID string, result RotationResult) (*Session, error) {
	s.mu.Lock()
	rec, ok := s.sessions[sessionID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNoSuchSession
	}
	if rec.Session.ApprovedTip != "" {
		s.mu.Unlock()
		return nil, ErrDrivenByItsExchange
	}
	s.Rotation.MarkCompleted(sessionID, result)
	rec.Session.RotationDone = true
	rec.Session.State = SessionRotated
	sess := rec.Session
	s.mu.Unlock()

	// Written down, because this is the other half of surviving the wait.
	//
	// The wait was made to survive a restart and this was not, so a session
	// came back after a restart having forgotten that its mandatory rotation
	// had been done — and demanded it again, on an agent where the rotation
	// route may not even be available. The session on disk is the record; the
	// tracker is a cache of it, rebuilt at startup.
	if werr := s.writeSession(rec); werr != nil {
		return nil, fmt.Errorf("the rotation was done but could not be recorded, "+
			"so it would be asked for again after a restart: %w", werr)
	}
	return &sess, nil
}

// Activate applies restored payload after cancel window and mandatory rotation.
// Cancel stops a recovery that should not complete.
//
// The cancel window is, in its own words, the time somebody who did not start
// a recovery has to stop it — and until now nothing could. Restarting the agent
// discarded the session, which was the only lever anybody had and a crude one;
// making sessions survive a restart removed even that, so the wait would have
// had no action attached to it at all.
//
// Deliberately does NOT require the recovery phrase. Somebody stopping an
// unwanted recovery is by definition not the person who started it, and
// demanding the phrase would mean only the attacker could cancel.
func (s *Service) Cancel(sessionID string) (*Session, error) {
	s.mu.Lock()
	rec, ok := s.sessions[sessionID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNoSuchSession
	}
	if rec.Session.ApprovedTip != "" {
		s.mu.Unlock()
		return nil, ErrDrivenByItsExchange
	}
	if rec.Session.State == SessionActivated {
		s.mu.Unlock()
		return nil, fmt.Errorf("this recovery has already completed and cannot be cancelled")
	}
	// Once an activation has begun the import (written down before it begins,
	// as State activating), the identity may be written in part; a cancel
	// then would leave it so. It is refused, and activating again finishes it.
	// Whoever may abandon it may end it as it is, where that leaves nothing
	// half done (EndBegun).
	if hasBegun(rec.Session) || s.activating[sessionID] {
		s.mu.Unlock()
		return nil, &ErrHasBegun{Instead: activateItAgain}
	}
	defer s.claimLocked(sessionID)()
	sess := rec.Session
	s.mu.Unlock()
	if err := s.endSession(sessionID); err != nil {
		return nil, err
	}
	sess.State = SessionCancelled
	return &sess, nil
}

// authenticationCountsFor is how recent an authentication must be to stand in
// for one taken now.
//
// Long enough that somebody is not asked twice inside one sitting, short enough
// that it cannot span the wait it is meant to be checked at the end of.
const authenticationCountsFor = 15 * time.Minute

// ErrNotAuthenticated means the recovery is controlled by somebody this agent
// cannot establish is the owner.
//
// A distinct type because it is not a failure of the recovery — the archive
// opened and the words were right. It is the second gate saying that
// controlling an identity and being its owner are different things.
type ErrNotAuthenticated struct {
	Required authprovider.Level
	Got      authprovider.Result
}

func (e *ErrNotAuthenticated) Error() string {
	if !e.Got.Measured {
		return "this recovery cannot complete because nothing here can establish who you are: " +
			e.Got.Why
	}
	return fmt.Sprintf("this recovery needs you authenticated to %q and you are %q",
		e.Required, e.Got.Level)
}

// ErrWordsDoNotOpen refuses an activation whose phrase does not open the
// archive. The words are asked for again at the end of the wait, and a
// mistyped phrase is the ordinary mistake there, so the session is not burned
// for it. It wraps the failure it stands for, a phrase of the wrong length or
// a slot that would not open, so that is still readable underneath it. A
// refusal that is about the archive itself is not wrapped: it is answered as
// it is (theArchiveItselfIsWhatFailed).
type ErrWordsDoNotOpen struct{ Err error }

func (e *ErrWordsDoNotOpen) Error() string {
	if e.Err == nil {
		return "those words do not open this archive"
	}
	return "those words do not open this archive: " + e.Err.Error()
}

func (e *ErrWordsDoNotOpen) Unwrap() error { return e.Err }

// theArchiveItselfIsWhatFailed says whether an archive refused something about
// itself rather than the words. Those refusals keep their own sentences and
// codes: a file that is not a backup, is damaged or cut short, is newer than
// this software, is not signed by its identity or whose signature does not
// hold (backup.IsAboutTheFile); one that needs shares, one whose shares do
// not open it, one that needs a passphrase, one whose passphrase does not
// open it, and one that is only part of a backup.
//
// Every other failure is wrapped as the words, so a new kind of error
// defaults to asking for the words again.
func theArchiveItselfIsWhatFailed(err error) bool {
	var needs *backup.ErrNeedsShares
	var badShares *backup.ErrSharesDoNotOpen
	return errors.As(err, &needs) ||
		errors.As(err, &badShares) ||
		backup.IsAboutTheFile(err) ||
		errors.Is(err, backup.ErrPassphraseDidNotOpen) ||
		errors.Is(err, backup.ErrPassphraseRequired) ||
		errors.Is(err, ErrIncrementalBackup)
}

// ActivateRequest carries what finishing a recovery needs and nothing else.
type ActivateRequest struct {
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase,omitempty"`
	// SharesB64 is what the holders returned, gathered again at activation.
	//
	// Asked for again here for the same reason the phrase is: neither is kept
	// across the wait, and gathering them at the end is what proves the
	// holders still agree NOW rather than that they agreed days ago.
	SharesB64 map[string]string `json:"shares_b64,omitempty"`
}

// Activate completes a recovery once its cancel window has elapsed.
//
// Takes the recovery phrase, which is not a redundant request. The phrase is
// deliberately not kept for the length of the window — see sessionRecord — so
// the archive is opened here rather than at the start, and the payload never
// sits on disk or in memory across the wait. Asking again also re-establishes
// that the person finishing this is the one who began it, two days later.
func (s *Service) Activate(sessionID string, req ActivateRequest) (*Session, error) {
	// Activate finishes a restore by the words, which never runs on a
	// machine (theWordsAreNotTakenOn).
	if err := theWordsAreNotTakenOn(s.Kind); err != nil {
		return nil, err
	}
	s.mu.Lock()
	rec, ok := s.sessions[sessionID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrNoSuchSession
	}
	if rec.Session.ApprovedTip != "" {
		s.mu.Unlock()
		return nil, ErrDrivenByItsExchange
	}
	if code := rec.Session.PuttingBack; code != "" {
		instead := wayOut(s.whatEndsLocked(rec))
		s.mu.Unlock()
		return nil, &ErrPuttingBack{Code: code, Instead: instead}
	}
	// One activation at a time. Two at once would each import the archive and
	// each rotate, so the second is refused while the first runs.
	if s.activating[sessionID] {
		s.mu.Unlock()
		return nil, ErrActivationInProgress
	}
	// None begins while another has begun and may be put back. One that has
	// begun is gone on with whatever else is held, or two would each wait for
	// the other to end; only never at the same moment as another.
	if s.anotherIsRunningLocked(sessionID) {
		s.mu.Unlock()
		return nil, &ErrAnotherRecoveryIsUnderWay{Running: true}
	}
	// Nor while another is being put back: what that takes away may be what
	// this one restored too, and finishing it takes the rest.
	if unfinished := s.thePutBackUnfinishedLocked(sessionID); unfinished != nil {
		s.mu.Unlock()
		return nil, unfinished
	}
	if rec.Session.Stage == "" && !(hasBegun(rec.Session) && s.keptWhatItReplaced(sessionID)) {
		if err := s.anotherIsUnderWayLocked(sessionID, true); err != nil {
			s.mu.Unlock()
			return nil, err
		}
	}
	release := s.claimLocked(sessionID)
	sess := rec.Session
	archive := rec.Archive
	s.mu.Unlock()
	defer release()

	// Past the import, a recovery is finished from the stage it reached and
	// never imported again: what was restored may already have been used.
	if sess.Stage != "" {
		return s.finishActivation(sessionID, rec)
	}

	// A recovery happens once.
	//
	// Activation rewrites the identity, the key event log and every restored
	// file, and re-seats the root seed. Running it a second time rolls all of
	// that back to whatever the archive held — undoing key rotations and
	// everything done since. The session used to be deleted from disk and left
	// in memory with its archive, so a completed recovery could be replayed for
	// as long as the process lived.
	if sess.State == SessionActivated {
		return nil, fmt.Errorf("this recovery has already been completed")
	}

	if remaining := s.CancelGate.Remaining(parseTime(sess.CompleteAfter)); remaining > 0 {
		return nil, &ErrCancelWindowActive{
			CompleteAfter: parseTime(sess.CompleteAfter),
			Remaining:     remaining,
		}
	}
	// A rotation recorded before activation can only come from the rotation
	// route, which extends an identity already on this machine: on a fresh one
	// there is none until the restore below writes it. So where this Identity
	// Agent can make the rotation itself, it does, after the restore
	// (rotateTheRestoredIdentity); only a library user with no rotator still
	// has to record one first.
	if s.RotateRestored == nil {
		if err := s.Rotation.RequireCompleted(sessionID); err != nil {
			return nil, err
		}
	}
	// The second gate. Controlling the identity is not the same as being the
	// person it belongs to, and until now completing a recovery asked only the
	// first question — the phrase opened the archive and the identity was
	// written straight in.
	//
	// Checked here rather than at the start, deliberately: a recovery waits days,
	// and an authentication from the day it began is not evidence about who is
	// finishing it. This is the moment that matters.
	if s.RequiredLevel != "" && s.RequiredLevel != authprovider.LevelUnknown {
		// A requirement this package does not recognise is a typo, and a typo
		// must not quietly turn a gate off. Unrecognised levels rank alongside
		// unknown, so "verifed" would be satisfied by having measured nothing.
		if !s.RequiredLevel.Known() {
			return nil, fmt.Errorf("this agent is configured to require an authentication level "+
				"it does not recognise (%q), so it cannot tell whether anybody meets it",
				s.RequiredLevel)
		}
		res := authprovider.Of(s.Authenticator)
		// And recently. An authentication is a statement about a moment, and a
		// recovery waits days — so a provider answering with a level it
		// established last week says nothing about who is finishing this. Fresh
		// existed and was tested and nothing consulted it, which made it look
		// load-bearing when it was not.
		if !res.Fresh(authenticationCountsFor) {
			return nil, &ErrNotAuthenticated{Required: s.RequiredLevel, Got: res}
		}
		// Measured is the whole premise of this package and was checked
		// nowhere: a provider returning a high level with Measured false and no
		// error satisfied the gate. Not having measured is not a measurement.
		if !res.Measured || !res.Level.AtLeast(s.RequiredLevel) {
			return nil, &ErrNotAuthenticated{
				Required: s.RequiredLevel,
				Got:      res,
			}
		}
	}
	if len(archive) == 0 {
		return nil, fmt.Errorf("this recovery has no archive to restore from")
	}
	if req.Mnemonic == "" {
		return nil, fmt.Errorf("the recovery phrase is needed again to finish this: " +
			"it is not kept while the waiting period runs")
	}

	shares, err := decodeShares(req.SharesB64)
	if err != nil {
		return nil, err
	}
	payload, err := RestoreFromArchive(archive, OpenRequest{
		Mnemonic:   req.Mnemonic,
		Passphrase: req.Passphrase,
		Shares:     shares,
	})
	if err != nil {
		// Not marked failed. A mistyped phrase is the ordinary case at this
		// point, and burning the session for it would mean starting the wait
		// again from the beginning.
		//
		// Only the archive's own refusals are carried as they are. Every other
		// failure is wrapped as the words, so a screen asks somebody to retype
		// them; a refusal of the archive itself — a file that is damaged or
		// not signed by its identity, one that needs shares or a passphrase or
		// whose shares or passphrase do not open it, one that is only part of
		// a backup — keeps its own sentence and code.
		if theArchiveItselfIsWhatFailed(err) {
			return nil, err
		}
		// Already said to be the words by this package: saying so twice
		// doubles the sentence.
		var words *ErrWordsDoNotOpen
		if errors.As(err, &words) {
			return nil, err
		}
		return nil, &ErrWordsDoNotOpen{Err: err}
	}
	// Opened by the words, the payload holds their seed: overwritten once
	// this activation is done with it, whatever it answers, as everything
	// else the archive held.
	defer payload.Wipe()
	// The words restore their own person's identity only: an identity with
	// owners is restored by an owner's approval, and nothing by the words
	// onto a machine. Refused before anything is checked or written.
	if err := whyTheWordsDoNotRestoreThis(payload); err != nil {
		return nil, err
	}
	// The phrase must produce the identity this session was started for.
	// Without this, a DIFFERENT valid archive-and-phrase pair supplied here
	// would restore somebody else's identity under a session that had already
	// waited out its window.
	restoredAID := payload.Manifest.IdentityAID
	if payload.Identity != nil {
		restoredAID = payload.Identity.AID
	}
	if sess.IdentityAID != "" && restoredAID != sess.IdentityAID {
		return nil, fmt.Errorf("those words open a different identity than the one this recovery started for")
	}
	// The archive is opened again here, so what was checked of it at the
	// start is checked of it again: its seed makes its identity's key, which
	// is the key that signed it.
	if err := s.verifyOwnKeyLog(payload); err != nil {
		return nil, err
	}
	return s.activateOpened(sessionID, rec, payload, restoredAID)
}

// activateOpened is an activation once its archive is open: the duress
// policy, the witnessed log, the import and the stages after it. A restore by
// a phrase reaches it from Activate, and a restore by an owner's approval from
// RestoreApproved, so both take one path.
func (s *Service) activateOpened(sessionID string, rec *sessionRecord, payload *RestoredPayload, restoredAID string) (*Session, error) {
	s.mu.Lock()
	sess := rec.Session
	s.mu.Unlock()
	if err := s.noteWhatItWrote(rec, payload, restoredAID); err != nil {
		return nil, &ErrRestoreCanBeRetried{Err: err}
	}

	// The third gate. Whether this person is acting freely, which neither the
	// phrase nor an authentication provider can answer — somebody being forced
	// satisfies both perfectly.
	//
	// Read from the ARCHIVE, and checked here rather than earlier, because a
	// recovery by definition runs on a device that does not hold this
	// identity's data. Reading the policy off local disk meant a fresh machine
	// found none, defaulted to no protection, and let the recovery through —
	// so the gate fired only on the owner's own machine, which is the one place
	// it is not needed. An attacker with the archive and the phrase stepped
	// around it by running the recovery anywhere else.
	//
	// The policy travels with the identity because it is a property of the
	// identity, not of a machine.
	if err := duressPolicyFrom(payload).Held(parseTime(sess.StartedAt), sess.DuressApprovals, time.Now()); err != nil {
		return nil, err
	}

	// The identity's witnessed log, before anything is written (ADR-061
	// section 10): a backup the identity has moved on from is refused, and a
	// question the witnesses cannot answer yet is waited on.
	if s.CheckWitnessedLog != nil {
		beyond, note, err := s.CheckWitnessedLog(WitnessCheck{AID: restoredAID, Archived: payload.KelEvents,
			Identity: payload.Identity, Seeds: [][]byte{payload.rootSeed(), payload.wordsSeed}})
		if err != nil {
			if hasBegun(sess) {
				err = s.waitsWhereItMayNotBeAbandoned(rec, err)
			}
			s.recordWaiting(rec, err)
			return nil, err
		}
		if note != "" {
			payload.notes = append(payload.notes, note)
		}
		if beyond != nil && beyond.Events > 0 {
			payload.notes = append(payload.notes, fmt.Sprintf("This identity's witnesses hold %d event(s) of its "+
				"key log made after this backup (%d rotation(s), %d interaction(s)). Its key history is "+
				"installed as they hold it; everything else is as it was on the backup's date.",
				beyond.Events, beyond.Establishment, beyond.Interactions))
		}
	}

	// A restore by an owner's approval begins on a machine that holds a root
	// seed of its own and no identity: its offer was signed with a key
	// derived from that seed. Act 3 sets aside what that seed made and a
	// refused restore puts it back, so the machine counts as fresh.
	fresh, moved, wrote, err := s.whatItBeginsWith(rec, payload, restoredAID)
	if err != nil {
		return nil, &ErrRestoreCanBeRetried{Err: err}
	}
	had, taken := rec.SeedBefore, rec.SeedTaken
	if !s.keptWhatItReplaced(sessionID) { // so what is here is what this import replaces
		seed, err := secureenclave.LoadRootSeed(s.DataDir)
		if err != nil && !errors.Is(err, secureenclave.ErrNoRootSeed) {
			return nil, &ErrRestoreCanBeRetried{Err: err}
		}
		had, taken = seedMark(seed), false
		clear(seed)
	}
	s.mu.Lock()
	rec.SeedBefore, rec.SeedTaken = had, taken
	rec.Session.State, rec.Session.Error = SessionActivating, ""
	rec.Session.Waiting, rec.Session.WaitingFor, rec.Session.Duplicity = "", nil, nil
	rec.Session.FreshMachine = fresh
	rec.Wrote = wrote
	if moved {
		// The identity this restore wrote has been used since. The archive is
		// not imported over it: only the stages after the import are left.
		rec.Session.Stage = StageWritten
		rec.Session.Warnings = append(rec.Session.Warnings, "This identity was used on this device after this "+
			"recovery stopped, so the backup was not restored over it again. To restore it, start another recovery.")
	}
	s.mu.Unlock()
	payload.sessionID = sessionID
	if err := s.writeSession(rec); err != nil {
		return nil, fmt.Errorf("could not record that this recovery is being activated: %w", err)
	}
	if moved {
		return s.finishActivation(sessionID, rec)
	}

	var contactLogsKept int
	if err := s.applyPayloadReporting(payload, &contactLogsKept); err != nil {
		var again *ErrRestoreCanBeRetried
		if errors.As(err, &again) {
			return nil, err
		}
		if secureenclave.IsRootSeedRefusal(err) {
			return nil, err
		}
		// Something of the archive may be written here: the recovery is under
		// way, with why it stopped, until it is activated again and finishes
		// or is abandoned and put back.
		sess.FreshMachine = fresh
		if s.anImportIsToBePutBack(sess) {
			s.mu.Lock()
			rec.Session.Error = err.Error()
			s.mu.Unlock()
			_ = s.writeSession(rec)
			return nil, err
		}
		// Refused for what THIS device is or holds, before anything was
		// written: the wrong kind of device, or a root seed the restore does
		// not replace. The recovery itself is not at fault, and is finished
		// on a device that takes it.
		var kind *ErrNotOnThisKindOfDevice
		var different *ErrADifferentSeedIsHeld
		var another *ErrAnotherIdentityIsHeld
		if errors.As(err, &kind) || errors.As(err, &different) || errors.As(err, &another) ||
			errors.Is(err, ErrTheWordsHeldDoNotMakeThisSeed) {
			// One that wrote something before it was refused has begun still,
			// and is abandoned or ended as one that has.
			if !s.keptWhatItReplaced(sessionID) {
				s.mu.Lock()
				rec.Session.State = SessionPending
				s.mu.Unlock()
				_ = s.writeSession(rec)
			}
			return nil, err
		}
		s.mu.Lock()
		rec.Session.State = SessionFailed
		rec.Session.Error = err.Error()
		s.mu.Unlock()
		s.ForgetFailed(sessionID)
		return nil, err
	}

	s.mu.Lock()
	rec.Session.Stage = StageWritten
	rec.Session.ArchiveEvents = len(payload.KelEvents)
	rec.Session.ContactLogsKept = contactLogsKept
	rec.Session.Warnings = append(rec.Session.Warnings, payload.notes...)
	s.mu.Unlock()
	if err := s.writeSession(rec); err != nil {
		return nil, &ErrRestoreCanBeRetried{Err: fmt.Errorf(
			"the identity was restored and that could not be recorded: %w", err)}
	}
	return s.finishActivation(sessionID, rec)
}

func (s *Service) applyPayload(payload *RestoredPayload) error {
	var kept int
	return s.applyPayloadReporting(payload, &kept)
}

// applyPayloadReporting is applyPayload, and says in *contactLogsKept how many
// of the backup's contact logs were left out in favour of a held verified log.
func (s *Service) applyPayloadReporting(payload *RestoredPayload, contactLogsKept *int) error {
	if payload == nil {
		return fmt.Errorf("empty restored payload")
	}
	if payload.Bundle == nil {
		return fmt.Errorf("this archive carries no sections")
	}

	// Everything is read and checked BEFORE anything is written.
	//
	// This ordering is the whole answer to a problem two earlier attempts got
	// wrong. Writing the key material last meant a machine that had lost
	// everything could fail the restore and lose the root seed with it, which
	// is the one thing no other copy exists of. Writing it first meant a
	// machine that already HELD an identity had that identity's seed
	// overwritten by any later failure — a malformed credentials section,
	// nothing to do with key material at all.
	//
	// Undoing the seed afterwards is not the fix either, and looked like one
	// for a while: the database import commits before those later sections are
	// parsed, so putting only the seed back leaves this machine's seed beside
	// the archive's identity. Every derived key then belongs to an identity
	// that is no longer in the store. Two coherent states became one
	// incoherent one.
	//
	// So nothing is written until everything that CAN be checked has been. A
	// malformed archive is refused having touched nothing at all, which is
	// what both of those attempts were reaching for. What remains after this
	// point is disk failure, which can still leave a restore half-applied —
	// that is real, and it is not something ordering can solve.
	//
	// And this machine is asked whether it can hold the root seed before
	// anything else is. The archive's seed is the owner's own root, so a machine
	// that would be refused founding an identity (handleSetRootSeed) must be
	// refused recovering one — otherwise recovery is the way round that gate.
	// Asked up front because restoring the files first and refusing at the seed
	// would leave this machine half-restored.
	//
	// Asked whether or not the archive carries a root_seed section. An archive
	// without one still restores an identity onto this machine, whose own seed
	// then has to be protected like any other, so the section being absent is
	// not a way round the check.
	if err := secureenclave.CheckRootSeedMayLiveHere(s.DataDir); err != nil {
		return err
	}
	// Whether this device held the identity before the restore: a restore in
	// place, whose record the archive's then updates.
	heldBefore := ""
	if s.Store != nil {
		if id, err := s.Store.GetIdentity(); err != nil {
			return fmt.Errorf("whether this device holds an identity could not be read: %w", err)
		} else if id != nil {
			heldBefore = id.AID
		}
	}
	checked, err := s.checkBeforeWriting(payload)
	if err != nil {
		return err
	}
	if checked.cleanup != nil {
		defer checked.cleanup()
	}
	// Which act the archive's root seed is stored by, and whether this device
	// takes it: its kind, the seed it holds, and for a machine whether it
	// holds an identity. Refused here, nothing has been written.
	act, err := s.whichSeedActThisRestoreTakes(payload)
	if err != nil {
		return err
	}
	if payload.sessionID != "" {
		if err := s.keepWhatTheImportReplaces(payload.sessionID, checked); err != nil {
			return &ErrRestoreCanBeRetried{Err: err}
		}
	}

	// Where the restore replaces the seed a machine made for itself, that is
	// done before any of the archive's files is written. The act sets aside
	// what the old seed made (its relay enrolment, the identifiers it minted,
	// its offer), by the same names the archive's own files are written
	// under: done after them, it would set the restored identity's files
	// aside in place of the machine's. A file that then fails leaves the
	// restored seed stored, and the next attempt finds it there unchanged.
	if act == aMachinesSeedIsReplaced {
		if err := s.restoreTheKeyMaterial(payload, act); err != nil {
			return err
		}
	}

	// The files next, by path, before a person's key material and the
	// identity.
	//
	// A file can fail for an ordinary reason: a database that is open and
	// busy for longer than a restore waits. They used to go last, in whatever
	// order a map gave them, so that left the root seed and the identity
	// already replaced and the files part-way through, and the session was
	// then marked failed, which ends a recovery that waited days. Done first,
	// a failure here has replaced nothing but some of these files, each with
	// what the archive holds, and writing them again is the same write, so
	// the session stays open for another attempt (ErrRestoreCanBeRetried).
	//
	// Nobody is signed in after a restore. The archive carries no such record,
	// and an older one here may name a sign-in that has ended since. It goes
	// before the files, so that one stopped among them leaves no sign-in beside
	// the archive's settings, and again after them, for one made meanwhile.
	if err := s.nobodyIsSignedIn(); err != nil {
		return &ErrRestoreCanBeRetried{Err: err}
	}
	if err := s.restoreTheFiles(checked.files, payload); err != nil {
		return &ErrRestoreCanBeRetried{Err: err}
	}
	if err := s.nobodyIsSignedIn(); err != nil {
		return &ErrRestoreCanBeRetried{Err: err}
	}

	if act != aMachinesSeedIsReplaced {
		if err := s.restoreTheKeyMaterial(payload, act); err != nil {
			return err
		}
	}
	machineSeed := payload.rootSeed() != nil && !payload.TheWordsReproduceItsRootSeed()
	if err := s.restoreWhatBackupsNeed(payload, checked, machineSeed); err != nil {
		return err
	}
	report, err := s.restoreTheDatabase(checked, payload.handOver)
	if err != nil {
		return err
	}
	*contactLogsKept = report.ContactLogsKept
	// The key events are written BEFORE the identity row. A restore that stops
	// part-way then leaves events with no identity, which is an identity not
	// yet restored, and never an identity whose log stops before its rotations
	// (which an owner check would read as a stage it is not at). Neither store
	// offers one transaction across the two, so the order is the guarantee.
	if s.Store != nil {
		// Where the merge of the archive's database has recorded the
		// identity, its key log was made, in the same write, the log the
		// proof checked (store.RecordFirstIdentity), and nothing parsed from
		// the archive's own section is written over it: on a machine no rule
		// would hold those events to the seed.
		recordedByTheMerge := ""
		if heldBefore == "" {
			id, err := s.Store.GetIdentity()
			if err != nil {
				return fmt.Errorf("whether the archive's database recorded the identity could not be read: %w", err)
			}
			if id != nil {
				recordedByTheMerge = id.AID
			}
		}
		for _, ev := range payload.KelEvents {
			// On a device that already held this identity, its key log is
			// what the device holds, and nothing of the archive's is written
			// over it: an archive's events are what its writer put there.
			if heldBefore != "" && ev.AID == heldBefore {
				continue
			}
			if recordedByTheMerge != "" && ev.AID == recordedByTheMerge {
				continue
			}
			if err := s.Store.SaveEvent(ev); err != nil {
				return fmt.Errorf("save kel event: %w", err)
			}
		}
		if payload.Identity != nil {
			if err := s.recordTheRestoredIdentity(payload, heldBefore != ""); err != nil {
				return err
			}
		}
		for _, c := range payload.Contacts {
			if err := s.restoreAContact(c.ContactRecord); err != nil {
				return fmt.Errorf("save contact %s: %w", c.AID, err)
			}
		}
		// A picture is kept only as a small thumbnail (package avatar), and
		// that holds for what a backup brings back, by its database and by
		// its contacts section alike. This runs after both have been written.
		if err := store.KeepOnlySmallPictures(s.Store); err != nil {
			log.Printf("[recovery] the restored pictures could not be checked: %v", err)
		}
	}

	// Credentials, settings and pending requests.
	//
	// These were collected, encrypted, digested and shipped, and then dropped
	// here — so an archive was valid, complete against its own manifest, and
	// restored less than it contained. Nothing that inspects an archive could
	// catch that; only restoring one and looking at what arrived.
	//
	// They were parsed by checkBeforeWriting, so a section that will not read
	// has already refused the restore before anything was written. Continuing
	// past one is how a partial restore comes to look like a whole one.
	if s.Store != nil {
		for _, c := range checked.credentials {
			unchecked, err := s.Store.RestoreCredential(c)
			// One the store's rule leaves out does not stop the rest.
			if err := report.Credentials.Note(c, unchecked, err); err != nil {
				return fmt.Errorf("restore credential %s: %w", c.SAID, err)
			}
		}
		payload.notes = append(payload.notes, notesOnCredentials(report.Credentials)...)
		if checked.settings != nil {
			if err := s.Store.SaveSettings(*checked.settings); err != nil {
				return fmt.Errorf("restore settings: %w", err)
			}
		}
		for _, p := range checked.pending {
			if err := s.Store.SavePendingRequest(p); err != nil {
				return fmt.Errorf("restore pending request: %w", err)
			}
		}
	}

	return nil
}

// notesOnCredentials tells the person of each credential of the backup that did
// not come back as it was, by its identifier.
func notesOnCredentials(c store.RestoredCredentials) []string {
	var notes []string
	for _, n := range []struct {
		saids []string
		say   string
	}{
		{c.Unchecked, "%d credential(s) you had accepted could not be checked against their identifiers. They are kept to " +
			"be shown, marked as unchecked, and nothing is granted on them. Ask whoever issued them to send them again: %s."},
		{c.LeftOut, "%d credential(s) waiting for your answer could not be checked against their identifiers and were not " +
			"restored. Ask whoever sent them to send them again: %s."},
		{c.AnotherHeld, "%d credential(s) of this backup were not restored, because this device holds another record under " +
			"the same identifier, which was kept: %s."},
		{c.LogNotRead, "%d credential(s) of this backup were not restored, because an event of the key log that names them " +
			"cannot be read here, so whether they were withdrawn is not known. Issue them again if they are still wanted: %s."},
	} {
		if len(n.saids) > 0 {
			notes = append(notes, fmt.Sprintf(n.say, len(n.saids), strings.Join(n.saids, ", ")))
		}
	}
	return notes
}

// recordTheRestoredIdentity writes the restored identity's record.
//
// An identity this device held before the restore (a restore in place) has
// its record updated from the archive's. One it did not hold is a first
// record, and is written only behind proof that the root seed stored now, the
// archive's, makes the key the archive's own key log names
// (store.RecordFirstIdentity). The database merge has usually written it
// already, by the same proof, and then nothing is written here: what that
// proof established of the key and its generation stands.
func (s *Service) recordTheRestoredIdentity(payload *RestoredPayload, heldBefore bool) error {
	held, err := s.Store.GetIdentity()
	if err != nil {
		return fmt.Errorf("read the identity record: %w", err)
	}
	if heldBefore {
		// A restore in place: the record this device holds stands. What an
		// archive says of the identity (its key, its generation, whether its
		// keys were handed over) is not believed over what was written here
		// behind proof and moved on with the identity's own events.
		return nil
	}
	if held != nil && held.AID != "" {
		if held.AID != payload.Identity.AID {
			return fmt.Errorf("save identity: %w: the archive's database holds %s and the archive names %s",
				store.ErrIdentifierMayNotChange, held.AID, payload.Identity.AID)
		}
		// The parsed section has the final say over what it alone states:
		// when the identity was made and how long its log is. What the proof
		// established stays.
		held.Created = payload.Identity.Created
		if payload.Identity.EventCount > held.EventCount {
			held.EventCount = payload.Identity.EventCount
		}
		if err := s.Store.SaveIdentity(*held); err != nil {
			return fmt.Errorf("save identity: %w", err)
		}
		return nil
	}
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil && !errors.Is(err, secureenclave.ErrNoRootSeed) {
		return fmt.Errorf("save identity: the root seed could not be read to check the identity against: %w", err)
	}
	// A log that cannot be read as signed is given to the check as no log,
	// and refused by it.
	log, logErr := store.SignedLogOf(payload.KelEvents)
	proof, err := foundingproof.Check(foundingproof.Inputs{Kind: s.Kind, Seed: seed, AID: payload.Identity.AID,
		Log: log, Index: payload.Identity.DerivationIndex, Salt: payload.Identity.FoundingSalt,
		HandOver: payload.handOver})
	if err != nil {
		if logErr != nil {
			return fmt.Errorf("save identity: %w: %v", err, logErr)
		}
		return fmt.Errorf("save identity: %w", err)
	}
	if err := s.Store.RecordFirstIdentity(*payload.Identity, proof); err != nil {
		return fmt.Errorf("save identity: %w", err)
	}
	return nil
}

// verifyOwnKeyLog is VerifyOwnKeyLog for this device, with what the archive's
// own database holds read from it.
func (s *Service) verifyOwnKeyLog(payload *RestoredPayload) error {
	holds, err := s.identifierInTheArchivesDatabase(payload)
	if err != nil {
		return err
	}
	return VerifyOwnKeyLog(payload, s.Kind, holds)
}

// identifierInTheArchivesDatabase is the identifier of the identity record the
// archive's database section holds, or empty where the archive carries no
// database or the database holds none. The database is unpacked to a working
// copy to be read, and the copy removed.
func (s *Service) identifierInTheArchivesDatabase(payload *RestoredPayload) (string, error) {
	if payload == nil || payload.Bundle == nil {
		return "", nil
	}
	raw, ok := payload.Bundle.Sections["sqlite_identity_db"]
	if !ok || len(raw) == 0 {
		return "", nil
	}
	dir, err := os.MkdirTemp(s.DataDir, backup.RestoringPrefix)
	if err != nil {
		return "", fmt.Errorf("make room to read the backed-up database: %w", err)
	}
	backup.InUse(dir)
	defer func() {
		backup.NoLongerInUse(dir)
		os.RemoveAll(dir)
	}()
	path := filepath.Join(dir, "identity.db")
	if err := unpackTheDatabase(path, raw); err != nil {
		return "", fmt.Errorf("unpack the backed-up database: %w", err)
	}
	return store.IdentifierInDatabaseFile(path)
}

// nobodyIsSignedIn removes the record of who is signed in, never between
// another's reading of it and its saving.
func (s *Service) nobodyIsSignedIn() error {
	remove := func() error {
		if err := os.Remove(filepath.Join(s.DataDir, store.BrowserKeySignInsFile)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if s.WhileNoSignInIsSaved == nil {
		return remove()
	}
	return s.WhileNoSignInIsSaved(remove)
}

// holdTheLists is HoldTheLists where one is given.
func (s *Service) holdTheLists() (loadAgain func()) {
	if s.HoldTheLists == nil {
		return func() {}
	}
	return s.HoldTheLists()
}

// restoreTheFiles writes an archive's files, in order, and then the two sign-in
// records it carries as sections of their own. Every list is held once, for all
// of them, so nothing is saved until the last is written.
func (s *Service) restoreTheFiles(files []fileSection, payload *RestoredPayload) error {
	defer s.holdTheLists()()
	for _, f := range files {
		if err := s.moveAside(payload.sessionID, f.rel); err != nil {
			return err
		}
		if err := backup.RestoreFile(s.DataDir, f.rel, f.raw); err != nil {
			return err
		}
	}
	if raw, ok := payload.Bundle.Sections["login_relationships"]; ok && len(raw) > 0 {
		path := filepath.Join(s.DataDir, "login_relationships.json")
		if err := atomicfile.Write(path, raw, 0600); err != nil {
			return fmt.Errorf("write login_relationships: %w", err)
		}
	}
	if raw, ok := payload.Bundle.Sections["login_forgotten_parties"]; ok && len(raw) > 0 {
		path := filepath.Join(s.DataDir, "login_forgotten_parties.json")
		if err := atomicfile.Write(path, raw, 0600); err != nil {
			return fmt.Errorf("write login_forgotten_parties: %w", err)
		}
	}
	return nil
}

// restoreTheKeyMaterial writes the parts of an archive that exist nowhere else.
//
// The root seed derives every pairwise contact, sign-in relationship, asset
// and log-signing key, and the credential vault's key. It is carried
// unwrapped inside the encrypted payload deliberately: the copy on the device
// the backup was made on may be sealed to that device's hardware, and a
// recovery onto new hardware must never need the old secure element.
//
// It is stored by the act that fits what it is (act, decided before anything
// was written by whichSeedActThisRestoreTakes): a person's own seed arrives on
// a person's device, and a machine's own seed takes the place of the seed a
// machine that waits to be owned made for itself, whose enrolment, offer and
// anything else it made are set aside in that same act. Either way it is
// wrapped under THIS device's key, and nothing is written on a machine that
// cannot hold a root seed (applyPayload asks first).
func (s *Service) restoreTheKeyMaterial(payload *RestoredPayload, act seedAct) error {
	changed, err := s.storeTheSeedByItsAct(act, payload)
	if err != nil {
		return err
	}
	if act != noSeedInTheArchive && s.TheRootSeedChanged != nil {
		// Whatever this process derived from a seed that was here before and
		// still holds (the credential vault's key) is forgotten. Asked where
		// the seed did not change too: forgetting a key that is derived again
		// costs nothing.
		_ = changed
		s.TheRootSeedChanged()
	}
	return nil
}

// restoreWhatBackupsNeed gives a restored Identity Agent what its backups
// need and the archive holds, and records what it does not.
//
// The keys its backups are sealed to are kept with where the machine backs up
// to, which is the machine's and is not carried as a file, so the archive
// carries them in a section of their own and that set is restored exactly:
// every owner's key, not only the one restoring. A machine that already holds
// keys, as on a restore in place, keeps its own, which are newer than the
// archive's and may have dropped an owner since; the person is told when the
// two differ. An archive made before the
// section existed carries none. For a machine with owners (machineSeed) the
// restoring owner's key is recorded then, and only if it unwrapped one of this
// archive's sealed slots, so it is one of the keys the archive was sealed to.
// Words that opened the archive through any other slot record nothing, and the
// person is told the machine has no key to seal its backups to.
//
// Where the machine backs up to, whether and when, and who holds a share of
// its recovery are not restored. The restore is recorded so status says which
// of them the machine still lacks (backup.SetAgainAfterRestore), and the
// person is told at the end of the restore.
func (s *Service) restoreWhatBackupsNeed(payload *RestoredPayload, checked *checkedPayload, machineSeed bool) error {
	keys, ownerBytes, err := s.sealKeysToRestore(payload, checked, machineSeed)
	if err != nil {
		return err
	}
	configs := backup.NewConfigStore(s.DataDir)
	if s.BackupService != nil && s.BackupService.ConfigStore != nil {
		configs = s.BackupService.ConfigStore
	}
	var missing []string
	if err := configs.ChangeConfig(func(cfg *backup.Config) error {
		switch {
		case keys == nil:
		case len(cfg.SealToPublicKeysB64) == 0:
			cfg.SetSealRecipients(keys, ownerBytes)
		case strings.Join(cfg.SealToPublicKeysB64, ",") != strings.Join(keys, ","):
			// A restore in place: the keys this machine holds now are newer than
			// the archive's, which may name an owner since removed. Kept, and said.
			payload.notes = append(payload.notes, "This Identity Agent already seals its backups to keys "+
				"that differ from the ones this backup names. It keeps its own; the backup's are not restored.")
		}
		// An owner's own key opened this archive, on this machine or on the
		// owner's device that approved its restore: how a machine with owners
		// comes to know that an owner has opened one of its backups
		// (backup.OwnersCheck).
		if machineSeed && (payload.wordsOpenASealedSlot || payload.openedByAnOwnersDevice) {
			cfg.OpenedByAnOwnerAt = time.Now().UTC().Format(time.RFC3339)
		}
		cfg.Restored = &backup.WhatARestoreLeftOut{
			At:       time.Now().UTC().Format(time.RFC3339),
			WasSplit: payload.wasSplit,
		}
		missing = backup.SetAgainAfterRestore(*cfg)
		return nil
	}); err != nil {
		return fmt.Errorf("record who this machine seals its backups to: %w", err)
	}
	if len(missing) > 0 {
		payload.notes = append(payload.notes, "These belong to the machine the backup was made on and "+
			"were not restored, so this Identity Agent needs them again: "+strings.Join(missing, "; ")+".")
	}
	return nil
}

// sealKeysToRestore is the set of keys restoreWhatBackupsNeed records, or nil
// for none.
func (s *Service) sealKeysToRestore(payload *RestoredPayload, checked *checkedPayload, machineSeed bool) (keys, ownerBytes []string, err error) {
	if checked.sealKeysCarried {
		return checked.sealKeys, checked.sealOwnerBytes, nil
	}
	if !machineSeed {
		return nil, nil, nil
	}
	if !payload.wordsOpenASealedSlot {
		payload.notes = append(payload.notes, "This Identity Agent has no key to seal its backups to: "+
			"the archive does not say whose keys they were, and the words that opened it are not "+
			"one of them. It sends no backup anywhere until its owner gives it one.")
		return nil, nil, nil
	}
	// The key that opened it, which for an owned machine is the owner
	// identity's key and not the words' own, with the bytes its slot carries.
	if payload.wordsSealOwnerBytes != nil {
		ownerBytes = []string{backup.EncodeB64(payload.wordsSealOwnerBytes)}
	}
	return []string{backup.EncodeB64(payload.wordsSealKey)}, ownerBytes, nil
}

// checkedPayload is everything an archive's sections mean, read and validated
// before the restore has written anything.
type checkedPayload struct {
	// files are the file sections to put back, in a fixed order: by path.
	files []fileSection

	credentials []store.CredentialRecord
	settings    *store.SettingsData
	pending     []store.PendingRequest

	// sealKeys are the keys the archive says its backups were sealed to, and
	// sealKeysCarried whether it says at all.
	sealKeys        []string
	sealKeysCarried bool
	// sealOwnerBytes are the owner bytes beside sealKeys, where the archive
	// carries them.
	sealOwnerBytes []string

	// databasePath is the archive's database, unpacked to a working copy and
	// already migrated to this build's schema — so importing it is a copy
	// between two databases known to be compatible, with the refusals already
	// made.
	databasePath string
	cleanup      func()
}

// checkBeforeWriting reads every section this code can parse, and resolves
// every path it would write, before the restore touches the machine.
//
// Doing this up front is what lets a failed restore leave the machine alone.
// Parsing as each section is written means the machine is already part-way
// through when a malformed one is found — key material replaced, database
// committed — and there is no coherent way back from there.
func (s *Service) checkBeforeWriting(payload *RestoredPayload) (*checkedPayload, error) {
	checked := &checkedPayload{}

	if raw, ok := payload.Bundle.Sections["credentials"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &checked.credentials); err != nil {
			return nil, fmt.Errorf("credentials in this archive could not be read: %w", err)
		}
	}
	if raw, ok := payload.Bundle.Sections["settings"]; ok && len(raw) > 0 {
		var settings store.SettingsData
		if err := json.Unmarshal(raw, &settings); err != nil {
			return nil, fmt.Errorf("settings in this archive could not be read: %w", err)
		}
		checked.settings = &settings
	}
	if raw, ok := payload.Bundle.Sections["pending_requests"]; ok && len(raw) > 0 {
		if err := json.Unmarshal(raw, &checked.pending); err != nil {
			return nil, fmt.Errorf("pending requests in this archive could not be read: %w", err)
		}
	}

	var serr error
	if checked.sealKeys, checked.sealKeysCarried, serr = backup.SealRecipientsIn(payload.Bundle.Sections); serr != nil {
		return nil, serr
	}
	if checked.sealOwnerBytes, _, serr = backup.SealOwnerBytesIn(payload.Bundle.Sections, checked.sealKeys); serr != nil {
		return nil, serr
	}

	// A section name is the one part of an archive that becomes a filesystem
	// path, so every one is resolved here. A name that does not land inside
	// the data directory refuses the archive rather than being discovered
	// part-way through writing the others.
	//
	// Never a path the backup deliberately leaves out, whatever an archive
	// says: which machines may act, which tokens are good and which bodies
	// are an AI agent's are decided after a restore, not restored, and the
	// identity database comes back only through its own section, migrated
	// and checked. The same list the backup leaves them out by, so the two
	// cannot drift. Passed over rather than refused, so an archive written
	// before a rule was added still restores. An older archive's sandbox.db
	// is restored as activity.db, unless the archive carries activity.db too
	// (FilesToRestore says why). The files come back sorted by path.
	files, left, err := backup.FilesToRestore(payload.Bundle.Sections)
	if err != nil {
		return nil, err
	}
	for _, f := range left {
		log.Printf("[recovery] not restoring %s from the archive: %s", f.Path, f.Reason)
	}
	// An archive whose record files were made before this key design is
	// refused whole, here, before anything is written: restored, they would
	// leave an Identity Agent that refuses to start (ADR-089 Amendment 1).
	// The same check start applies to the data directory.
	var earlier []string
	for _, f := range files {
		// The names the files here have, which FilesToRestore does not see.
		if why := backup.NotRestoredHere(s.DataDir, f.Rel); why != "" {
			log.Printf("[recovery] not restoring %s from the archive: %s", f.Rel, why)
			continue
		}
		if what := store.EarlierSchemeFile(filepath.ToSlash(f.Rel), f.Raw); what != "" {
			earlier = append(earlier, what)
		}
		checked.files = append(checked.files, fileSection{rel: f.Rel, raw: f.Raw})
	}
	if len(earlier) > 0 {
		return nil, fmt.Errorf("%w: this backup was made before the key design this build runs "+
			"(ADR-089 Amendment 1), and holds %s, which this build does not read",
			store.ErrStateFromBeforeThisKeyDesign, strings.Join(earlier, ", "))
	}
	// So is one whose activity log this build does not know: restored, it
	// would keep this Identity Agent from starting again. A check with no
	// store to restore into has made its own room (CheckItWouldRestore).
	if s.Store != nil {
		if err := refuseANewerActivityLog(s.DataDir, checked.files); err != nil {
			return nil, err
		}
	}

	// The database, unpacked and brought to this build's schema — here, before
	// the seed is written, rather than during the restore.
	//
	// Everything that makes a backup unusable rather than merely old is
	// decided by PrepareSnapshotForImport: a schema newer than this build
	// understands, a file that is not an identity database, a migration that
	// will not apply. Those are ordinary conditions, not disk failure. Left
	// until the import they land AFTER the root seed has been reseated, which
	// is the incoherent "new seed, old database" state this whole ordering
	// exists to prevent — so they have to be reached first.
	if err := s.prepareTheDatabase(payload, checked); err != nil {
		if checked.cleanup != nil {
			checked.cleanup()
		}
		return nil, err
	}
	return checked, nil
}

func (s *Service) prepareTheDatabase(payload *RestoredPayload, checked *checkedPayload) error {
	raw, ok := payload.Bundle.Sections["sqlite_identity_db"]
	if !ok || len(raw) == 0 {
		return nil
	}
	if _, ok := s.Store.(*store.SQLiteStore); !ok {
		return nil
	}

	// Anything a previous run left behind when it died mid-way. This is a
	// plaintext copy of the whole identity store, and nothing else removes it.
	backup.SweepUpAbandoned(s.DataDir)

	dir, err := os.MkdirTemp(s.DataDir, backup.RestoringPrefix)
	if err != nil {
		return fmt.Errorf("make room for the backed-up database: %w", err)
	}
	backup.InUse(dir)
	checked.cleanup = func() {
		backup.NoLongerInUse(dir)
		os.RemoveAll(dir)
	}

	path := filepath.Join(dir, "identity.db")
	if err := unpackTheDatabase(path, raw); err != nil {
		return fmt.Errorf("unpack the backed-up database: %w", err)
	}
	if err := store.PrepareSnapshotForImport(path); err != nil {
		return saidToBeNewer(err)
	}
	checked.databasePath = path
	return nil
}

// unpackTheDatabase puts the archive's copy of the identity database at path
// whole: a crash leaves the whole file or none of it, never a torn one.
func unpackTheDatabase(path string, raw []byte) error {
	return atomicfile.Write(path, raw, 0600)
}

// restoreTheDatabase brings back the identity database the archive carries.
//
// This runs FIRST, before anything is restored through the store, and that
// ordering is deliberate. The archive holds the same data twice — once as the
// database itself, once as parsed sections — and whichever is applied second
// wins. The parsed sections are the ones this code understands and can fail
// loudly on, so they go last and have the final say; the database goes first
// and carries across everything the parsed sections do not know about.
//
// See SQLiteStore.ImportSnapshot for why this is not simply a file write.
func (s *Service) restoreTheDatabase(checked *checkedPayload, handOver *foundingproof.HandOver) (report store.ImportReport, err error) {
	if checked.databasePath == "" {
		return report, nil
	}
	sqlStore, ok := s.Store.(*store.SQLiteStore)
	if !ok {
		return report, nil
	}
	// The seed stored now is the archive's, stored a moment ago by its act:
	// the identity row is copied only where that seed makes the key the
	// backup's own log names (store.ImportSnapshot).
	seed, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil && !errors.Is(err, secureenclave.ErrNoRootSeed) {
		return report, fmt.Errorf("the root seed could not be read to check the restored identity against: %w", err)
	}
	return sqlStore.ImportSnapshotProving(checked.databasePath, store.SeedAndKind{Seed: seed, Kind: s.Kind,
		HandOver: handOver})
}

// Retrieve loads an opaque .iab archive from backup-only device, local path, or cloud stub.
func (s *Service) Retrieve(req RetrieveRequest) (*RetrieveResponse, error) {
	switch req.Source {
	case SourceBackupOnlyDevice:
		return s.retrieveFromBackupOnly(req)
	case SourceLocalFile:
		return s.retrieveFromLocal(req)
	case SourceCloud:
		return s.retrieveFromCloud(req)
	default:
		return nil, fmt.Errorf("unknown retrieve source %q", req.Source)
	}
}

func (s *Service) retrieveFromBackupOnly(req RetrieveRequest) (*RetrieveResponse, error) {
	if s.BackupService == nil {
		return nil, fmt.Errorf("backup service not configured")
	}
	if req.IdentityAID == "" {
		return nil, fmt.Errorf("identity_aid required for backup-only retrieval")
	}
	// The same checks the HTTP download route was given. This is the sibling
	// read path and it was left unvalidated, so it joined a caller-supplied
	// identifier and filename onto a path exactly as that one used to.
	if err := backup.AcceptableAID(req.IdentityAID); err != nil {
		return nil, err
	}
	if req.ArchiveName != "" {
		if err := backup.AcceptableArchiveName(req.ArchiveName); err != nil {
			return nil, err
		}
	}
	paths, err := s.BackupService.ListReceived(req.IdentityAID)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no archives received for identity %s", req.IdentityAID)
	}
	path := paths[len(paths)-1]
	if req.ArchiveName != "" {
		path = filepath.Join(s.DataDir, "backup_receive", req.IdentityAID, req.ArchiveName)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &RetrieveResponse{
		Source:      SourceBackupOnlyDevice,
		Path:        path,
		ArchiveName: filepath.Base(path),
		ArchiveB64:  base64.StdEncoding.EncodeToString(raw),
		SizeBytes:   len(raw),
	}, nil
}

// maxArchiveOnDisk bounds what local retrieval will read into memory.
const maxArchiveOnDisk = 2 << 30 // 2 GiB

func (s *Service) retrieveFromLocal(req RetrieveRequest) (*RetrieveResponse, error) {
	if req.LocalPath == "" {
		return nil, fmt.Errorf("local_path required for local retrieval")
	}
	// It has to BE an archive. That is the check, and confining the path was
	// not.
	//
	// This read whatever absolute path it was handed and returned the bytes
	// base64-encoded, which makes it a general file-read rather than a way to
	// fetch a backup. The file that matters most is the root seed: on every
	// platform without a hardware wrapper it is stored unwrapped, and it
	// derives both the backup key and the seal keypair — so one read of it
	// opens every archive that identity has ever written, without the recovery
	// phrase ever being involved.
	//
	// Confining the path to this agent's own export directory would close that
	// and break the only situation this route exists for. Somebody restoring
	// onto a new machine has an empty data directory and their archive on a USB
	// stick or in their downloads; the export directory is written by exactly
	// one thing, which is this agent making a backup, and a fresh machine has
	// never done that.
	//
	// So the file is read and then required to be an archive. Its contents are
	// sealed, so returning one discloses nothing that holding it did not
	// already; a file that is not one is refused before any of it goes back.
	clean := filepath.Clean(req.LocalPath)

	// Followed symlinks land somewhere else by definition, and a symlink is how
	// a confined directory stops being confined.
	info, lerr := os.Lstat(clean)
	if lerr != nil {
		return nil, lerr
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("that is not a file")
	}
	if info.Size() > maxArchiveOnDisk {
		return nil, fmt.Errorf("that file is too large to be an archive")
	}

	raw, err := os.ReadFile(clean)
	if err != nil {
		return nil, err
	}
	if !backup.LooksLikeAnArchive(raw) {
		return nil, fmt.Errorf("that is not an archive: local retrieval reads backups, " +
			"and returning anything else would make this a way to read any file on this machine")
	}
	return &RetrieveResponse{
		Source:      SourceLocalFile,
		Path:        clean,
		ArchiveName: filepath.Base(clean),
		ArchiveB64:  base64.StdEncoding.EncodeToString(raw),
		SizeBytes:   len(raw),
	}, nil
}

func (s *Service) retrieveFromCloud(req RetrieveRequest) (*RetrieveResponse, error) {
	if s.BackupService == nil {
		return nil, fmt.Errorf("backup service not configured")
	}
	if req.CloudRef == "" {
		return nil, fmt.Errorf("cloud_ref (destination id) required for cloud retrieval")
	}
	cfg, err := s.BackupService.LoadConfig()
	if err != nil {
		return nil, err
	}
	var dest *backup.Destination
	for i := range cfg.Destinations {
		if cfg.Destinations[i].ID == req.CloudRef {
			dest = &cfg.Destinations[i]
			break
		}
	}
	if dest == nil {
		return nil, fmt.Errorf("backup destination %q not found", req.CloudRef)
	}
	if dest.Type != backup.DestCloudUser {
		return nil, fmt.Errorf("destination %q is not user-managed cloud", req.CloudRef)
	}
	path, key, size, done, err := s.BackupService.PullLatestArchiveToFile(*dest)
	if err != nil {
		return nil, err
	}
	return &RetrieveResponse{
		Source:     SourceCloud,
		Path:       key,
		ArchiveRef: s.keepFetched(path, key, done),
		SizeBytes:  int(size),
		Message:    "retrieved encrypted archive from user-managed cloud",
	}, nil
}

// backupDownloadClient has a timeout: the default client has none, so a peer
// that stops sending would hold the download forever.
var backupDownloadClient = &http.Client{Timeout: 15 * time.Minute}

// maxBackupArchiveBytes is the most of an archive the core will take from a peer.
var maxBackupArchiveBytes = boundedread.Archive

// FetchBackupOnlyArchive downloads opaque archive bytes from a paired backup-only agent.
func FetchBackupOnlyArchive(baseURL, identityAID, archiveName string) ([]byte, error) {
	url := fmt.Sprintf("%s/api/backup/receive/%s/download/%s", trimSlash(baseURL), identityAID, archiveName)
	resp, err := backupDownloadClient.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b := boundedread.Snippet(resp.Body)
		return nil, fmt.Errorf("backup download %d: %s", resp.StatusCode, b)
	}
	return boundedread.All(resp.Body, maxBackupArchiveBytes)
}

func decodeArchiveInput(archiveB64 string) ([]byte, error) {
	// The path branch is gone. Both callers passed an empty string, so it was
	// dead — and it was an unconstrained ReadFile of a caller-supplied path,
	// which is the exact primitive this package just removed from the two
	// routes that could reach it. A dead one is one argument away from being
	// live.
	if archiveB64 == "" {
		return nil, fmt.Errorf("archive_b64 required")
	}
	return base64.StdEncoding.DecodeString(archiveB64)
}

func parseTime(ts string) time.Time {
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return time.Time{}
	}
	return t
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

// MarshalSession exports session JSON for persistence tests.
func MarshalSession(sess Session) ([]byte, error) {
	return json.Marshal(sess)
}

// decodeShares turns what came back from holders into what an archive needs.
func decodeShares(in map[string]string) (map[string][]byte, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(in))
	for id, b64 := range in {
		raw, err := backup.DecodeB64(b64)
		if err != nil {
			return nil, fmt.Errorf("the share from %s could not be read", id)
		}
		out[id] = raw
	}
	return out, nil
}

// fileSection is a file an archive carries, and where it goes.
type fileSection struct {
	rel string
	raw []byte
}

// ErrRestoreCanBeRetried is a restore that stopped before it wrote the key
// material or the identity, having put back only some of the archive's files,
// each as the archive holds it, for a reason that passes, such as a database
// busy for longer than a restore waits. The session stays open, and asking to
// finish it again completes it.
type ErrRestoreCanBeRetried struct{ Err error }

func (e *ErrRestoreCanBeRetried) Error() string {
	return "the restore stopped before replacing this identity, and can be finished by trying again: " + e.Err.Error()
}

func (e *ErrRestoreCanBeRetried) Unwrap() error { return e.Err }

// restoreAContact writes a contact from the archive's contacts section. The
// database the archive carries has, as a rule, already brought it back with
// our own identifier and the bytes its key is made from, and a save never
// takes those away (store.SaveContact). Where it has not (a contact of scheme
// 1 that only the section carries), the bytes are recorded as drawn and the
// contact given them, once.
func (s *Service) restoreAContact(c store.ContactRecord) error {
	if c.KeyScheme == 1 && len(c.KeyBytes) > 0 {
		held, err := s.Store.GetContact(c.AID)
		if err != nil {
			return err
		}
		if held == nil || (held.RelationshipAID == "" && held.KeyBytes == nil) {
			if err := s.Store.RecordDraw(1, c.KeyBytes); err != nil && !errors.Is(err, store.ErrDrawRepeated) {
				return err
			}
			return s.Store.GiveContactItsKey(c)
		}
	}
	// The rest of the contact, saved around whatever identifier of ours the
	// row already holds: a save never writes one (store.SaveContact).
	c.RelationshipAID, c.KeyScheme, c.KeyBytes = "", 0, nil
	return s.Store.SaveContact(c)
}
