package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/enrolsecret"
	"identity-agent-core/iacrypto"

	keri "github.com/grapeid/keri-go"
)

// Spreading control of an identity across more than one party.
//
// The identity exists and works throughout. What changes is who controls it:
// the key set grows, the threshold rises, and the owner seals are rewritten —
// in one rotation, keeping the identifier. An identity that changed identifier
// when control moved would lose every relationship it had, which is the thing
// the whole ownership design exists to prevent.
//
// The obvious case is a group taking joint control of something one of them
// created. It is not the only one: spreading control of your own identity so
// that recovery does not depend on a single key is the same operation, and so is
// handing an identity over entirely. Nothing here knows which it is doing.
//
// It is deliberately NOT part of founding. One party creates an identity and it
// works immediately; bringing others in is a separate, later, unhurried step. A
// ceremony that had to complete first would make founding wait on everybody's
// diary.
//
// NO KEY MATERIAL CROSSES THE WIRE. Each incoming party's agent derives a key
// on their own device and sends the public half. What this collects is a list of
// public keys and a number.

// ceremonyState is where a ceremony has got to.
const (
	ceremonyCollecting = "collecting"
	// ceremonySigning is every incoming owner and enough of the owners named
	// now accepted, and the rotation is prepared and waiting for the
	// signatures only their devices can make.
	ceremonySigning   = "signing"
	ceremonyApplied   = "applied"
	ceremonyFailed    = "failed"
	ceremonyAbandoned = "abandoned"
)

// OwnerCeremony is one attempt to change who controls an identity.
//
// It ends in one rotation the owners sign to the next-keys threshold the
// event before set, laid out as theOwnersKeyState lays it out (ADR-087
// Amendment 6). Every owner who takes part holds an invite code, the owners
// already named included: one path collects what each of them hands over,
// and one path signs for each of them.
type OwnerCeremony struct {
	ID string `json:"id"`
	// Threshold is how many of the resulting owners must act in the next
	// rotation: 1 to the number of owners. The machine is never counted.
	Threshold int `json:"threshold"`
	// HandOver is a ceremony whose rotation lists no machine key: the owners
	// take the signing weights, and after it this Identity Agent holds no key
	// of the identity and derives none.
	HandOver bool `json:"hand_over,omitempty"`
	// NewMachineKey is a ceremony whose rotation lists the machine's key at
	// its next generation in place of the key in force: the machine's routine
	// change of key, which the owners name and the new key signs (ADR-087
	// Amendment 6, rule 9). The machine never makes that rotation by itself.
	NewMachineKey bool `json:"new_machine_key,omitempty"`
	// Remove is the owners named now who the rotation no longer names.
	Remove []string `json:"remove,omitempty"`
	// Replacement is set where this Identity Agent is a machine waiting to be
	// owned, and the ceremony is the owners' rotation that names its offered
	// key in place of a machine lost with no backup (rule 12). Nil for every
	// ceremony of an identity held here.
	Replacement *aReplacement `json:"replacement,omitempty"`
	// Restore is set where the ceremony makes the recovery rotation of a
	// restore whose approving owner does not meet the owners' threshold
	// alone: the restore and the approving owner's opening, which every
	// owner's device checks the new machine key against
	// (a_restore_is_made_by_the_owners_ceremony.go). Nil otherwise.
	Restore *aRestoresCeremony `json:"restore,omitempty"`
	// From is the digest of the newest establishment event when the ceremony
	// started, and PriorNextThreshold its next-keys threshold: the owners
	// named in it must meet that threshold for the rotation to be made, and a
	// ceremony started from one event is never made on top of another.
	From               string          `json:"from,omitempty"`
	PriorNextThreshold json.RawMessage `json:"prior_next_threshold,omitempty"`
	// StageSince is when the rotation being signed now was prepared, so the person
	// who started the ceremony can be told how long it has been waiting for
	// signatures. Empty before there is one.
	StageSince *time.Time `json:"stage_since,omitempty"`
	// Stage, PendingRawB64 and PendingSAID are the rotation being signed now:
	// "rot1", the event's bytes as the owners' devices are shown them, and its
	// digest. Empty until enough owners have accepted.
	Stage         string `json:"stage,omitempty"`
	PendingRawB64 string `json:"pending_raw_b64,omitempty"`
	PendingSAID   string `json:"pending_said,omitempty"`
	// Invited is one entry per owner who may take part: each owner named now
	// and not removed, then each person being brought in, in the order they
	// were named, so a half-finished ceremony can say who is still missing
	// rather than only how many.
	Invited []CeremonyInvitee `json:"invited"`
	Status  string            `json:"status"`
	// Detail explains a failure in words somebody can act on. A ceremony that
	// failed and does not say why leaves everyone unsure whether control
	// actually changed.
	Detail    string    `json:"detail,omitempty"`
	StartedAt time.Time `json:"started_at"`
	AppliedAt time.Time `json:"applied_at,omitempty"`
	// RotationSAID is the event that made it real, so the ceremony record and
	// the key log can be reconciled by anyone reading both.
	RotationSAID string `json:"rotation_said,omitempty"`

	// backupKeys are the keys the owners who accepted gave for this Identity
	// Agent's backups to be sealed to, held until the rotation is made and
	// they are recorded (theBackupsFollowTheOwners), or the ceremony ends some
	// other way. Kept in the ceremony's file (storedCeremony) and in no
	// answer: they are the machine's to use, and nobody's to read here.
	backupKeys []anOwnersBackupKey
	// backupsFollowed is that the backups' keys have been made those of the
	// owners the rotation names, so it is not done twice.
	backupsFollowed bool
}

// storedCeremony is a ceremony as its file holds it.
type storedCeremony struct {
	OwnerCeremony
	BackupKeys      []anOwnersBackupKey `json:"backup_keys,omitempty"`
	BackupsFollowed bool                `json:"backups_followed,omitempty"`
}

// CeremonyInvitee is one owner who may take part: one named now, or one being
// brought in.
type CeremonyInvitee struct {
	Name string `json:"name"`
	// Token is the invite they redeem, and InviteURL is what becomes their QR
	// code. One each: a shared code could be redeemed twice by the same person
	// and leave a place at the table unfilled.
	//
	// Token is the clear code, held only on the value returned to the owner
	// when the ceremony starts. What is saved is TokenDigest, so the file
	// holds no code that can still accept. (The Binding a person brought in
	// gives when they accept names their code, which by then is spent.)
	//
	// That is not the same as a copy of the file being unable to accept in
	// someone's place. InviteURL is saved too, and the signed offer it names
	// (served at /i/<ask>) carries the clear code; that offer is held in memory
	// and served until the agent restarts. So a copy of this file taken while
	// the agent is running, and reaching it, can still be used to accept. After
	// a restart the URL resolves to nothing, and the saved InviteURL is dead.
	Token       string `json:"token,omitempty"`
	TokenDigest string `json:"token_digest,omitempty"`
	InviteURL   string `json:"invite_url"`

	// Existing is an owner the newest establishment event names. OwnerAID is
	// then set when the ceremony starts, Place is the owner's place among the
	// event's owner seals, and Committed is the owner's pair of next-key
	// digests as the event lists it: the key the owner reveals must be the one
	// Committed[0] commits to.
	Existing  bool     `json:"existing,omitempty"`
	Place     int      `json:"place,omitempty"`
	Committed []string `json:"committed,omitempty"`

	// OwnerAID is the owner identity the rotation names by an owner seal:
	// never a relationship's identifier. Filled in for an incoming owner when
	// they accept, from their own device, with both public halves: the key they
	// sign with now, and the one they commit to rotating into. A key set that
	// commits to no successors can never rotate again, so an identity that took
	// on owners without collecting these would have made its last ownership
	// change without knowing it.
	OwnerAID      string    `json:"owner_aid,omitempty"`
	PublicKey     string    `json:"public_key,omitempty"`
	NextPublicKey string    `json:"next_public_key,omitempty"`
	AcceptedAt    time.Time `json:"accepted_at,omitempty"`
	// NextPostQuantumDigest is the post-quantum commitment that goes beside the
	// classical one in the owner's next keys.
	NextPostQuantumDigest string `json:"next_post_quantum_digest,omitempty"`
	// LastSeenAt is when this owner's invite code was last used on the routes a
	// device reads the ceremony from. It is proof the code was used, not that the
	// person opened the Identity Agent app and saw anything: those routes are public and reached
	// by the code alone, and the code travels in the invite link, so whoever has
	// the link can make it move. The screen says "a look was recorded" and no
	// more. It is kept only while the ceremony is under way (saveCeremony drops it
	// when the ceremony is made, stopped or has failed), so it is never a lasting
	// log of when a person used their phone.
	LastSeenAt *time.Time `json:"last_seen_at,omitempty"`
	// SignedStage is the rotation ("rot1") this owner's device last signed, so
	// who is still to sign can be shown.
	SignedStage string `json:"signed_stage,omitempty"`
	// RotationSigs are, for an owner brought in, the signatures their device
	// handed in over the rotation of SignedStage, served with the terms so
	// each owner named now checks them before signing (an owner brought in
	// signs first).
	RotationSigs []string `json:"rotation_sigs,omitempty"`
	// Binding is the proof an owner taking part gave when they accepted that
	// the keys above are theirs: the binding statement as signed and its
	// signature, by a person brought in's identity (with its key log) or by
	// the key an owner named now reveals (an_incoming_owners_keys_are_its_own.go).
	Binding *anOwnersBinding `json:"binding,omitempty"`
}

// Accepted reports whether this person has taken part yet.
func (c CeremonyInvitee) Accepted() bool {
	return c.OwnerAID != "" && c.PublicKey != "" && c.NextPublicKey != ""
}

// theOwnersNamedNowCanAct reports whether the owners named now who have
// accepted meet the next-keys threshold the event before set, and, where the
// identity is handed over, whether enough owners take part to sign it.
func (c *OwnerCeremony) theOwnersNamedNowCanAct() bool {
	var places []int
	taking := 0
	for _, inv := range c.Invited {
		if !inv.Accepted() {
			continue
		}
		taking++
		if inv.Existing {
			places = append(places, 2*inv.Place, 2*inv.Place+1)
		}
	}
	if len(c.PriorNextThreshold) == 0 {
		return false
	}
	met, err := keri.SatisfiesThreshold(c.PriorNextThreshold, places)
	if err != nil || !met {
		return false
	}
	return !c.HandOver || taking >= c.Threshold
}

// Outstanding lists who has not accepted yet and is still needed: every
// person being brought in, and the owners named now while those who accepted
// do not yet meet the threshold.
func (c *OwnerCeremony) Outstanding() []string {
	enough := c.theOwnersNamedNowCanAct()
	var waiting []string
	for _, invitee := range c.Invited {
		if invitee.Accepted() || (invitee.Existing && enough) {
			continue
		}
		name := invitee.Name
		if name == "" {
			name = "an unnamed invitee"
		}
		waiting = append(waiting, name)
	}
	return waiting
}

// ceremonyFile holds the one ceremony in progress.
//
// One at a time, deliberately. Two overlapping ceremonies would each rotate
// from a key set the other had already replaced, so the second would be built
// on a state that no longer exists — and the failure would appear at the end,
// after everybody had already signed.
const ceremonyFile = "owner_ceremony.json"

var ceremonyMu sync.Mutex

func (s *CoreServer) ceremonyPath() string {
	return filepath.Join(s.DataDir, ceremonyFile)
}

// loadCeremony reads the ceremony in progress, or nil. Callers hold the lock.
func (s *CoreServer) loadCeremony() (*OwnerCeremony, error) {
	raw, err := os.ReadFile(s.ceremonyPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var stored storedCeremony
	if jerr := json.Unmarshal(raw, &stored); jerr != nil {
		return nil, fmt.Errorf("the ceremony record is unreadable: %w", jerr)
	}
	c := stored.OwnerCeremony
	c.backupKeys, c.backupsFollowed = stored.BackupKeys, stored.BackupsFollowed
	// A record an earlier version saved with clear codes is carried to digests
	// the first time it is read, and rewritten without them. If that cannot be
	// done the read fails: clear codes are not left behind a running agent.
	clear := false
	for i := range c.Invited {
		if c.Invited[i].Token != "" {
			clear = true
		}
	}
	if clear {
		if err := s.saveCeremony(&c); err != nil {
			return nil, fmt.Errorf("the ceremony record holds clear invite codes and could not be rewritten: %w", err)
		}
		// What the caller sees is what is on disk: digests, no codes.
		for i := range c.Invited {
			if t := c.Invited[i].Token; t != "" {
				c.Invited[i].TokenDigest, c.Invited[i].Token = enrolsecret.Digest(t), ""
			}
		}
	}
	return &c, nil
}

// migrateCeremony makes a ceremony record from an earlier version keep digests
// only. Called as the server is made; an error stops it starting.
func (s *CoreServer) migrateCeremony() error {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	_, err := s.loadCeremony()
	return err
}

// saveCeremony records it. Callers hold the lock.
//
// Invite codes are written as digests only; c itself is not changed, so the
// caller that just minted the codes can still hand them out.
func (s *CoreServer) saveCeremony(c *OwnerCeremony) error {
	stored := *c
	stored.Invited = append([]CeremonyInvitee(nil), c.Invited...)
	for i := range stored.Invited {
		if t := stored.Invited[i].Token; t != "" {
			stored.Invited[i].TokenDigest = enrolsecret.Digest(t)
			stored.Invited[i].Token = ""
		}
	}
	// A ceremony that is over keeps no record of when anybody looked at it.
	switch stored.Status {
	case ceremonyApplied, ceremonyFailed, ceremonyAbandoned:
		for i := range stored.Invited {
			stored.Invited[i].LastSeenAt = nil
		}
	}
	// One that ended without its rotation changed no owner, so the backup
	// keys given for it are for nothing.
	if stored.Status == ceremonyFailed || stored.Status == ceremonyAbandoned {
		stored.backupKeys = nil
	}
	raw, err := json.MarshalIndent(&storedCeremony{OwnerCeremony: stored, BackupKeys: stored.backupKeys,
		BackupsFollowed: stored.backupsFollowed}, "", "  ")
	if err != nil {
		return err
	}
	// Written beside and renamed. A half-written ceremony would read as one
	// nobody had joined, and the people who had already accepted would have to
	// do it again with no way to know they needed to.
	if err := atomicfile.Write(s.ceremonyPath(), raw, 0o600); err != nil {
		return err
	}
	return nil
}

// CeremonyExtras are what an owner's device sends beside its keys: the
// post-quantum commitment that goes beside its classical next key, the proof
// that binds them, and the key this Identity Agent's backups are sealed to for
// that owner.
type CeremonyExtras struct {
	NextPostQuantumDigest string `json:"next_post_quantum_digest,omitempty"`
	// Binding is an owner's proof that the keys they give are their own,
	// kept and served with the terms so every other owner's device can check
	// it (theIncomingOwnersProved, theRevealingOwnersProved).
	Binding *anOwnersBinding `json:"binding,omitempty"`
	// backupKey is the key this Identity Agent's backups will be sealed to
	// for this owner, or nil where they gave none.
	backupKey *anOwnersBackupKey
}

// recordAcceptance stores one owner's keys against their invite code.
//
// An owner named now accepts as the owner identity the log names them by,
// and reveals the key their pair in the newest establishment event commits
// to; anything else is refused. A person being brought in names the owner
// identity their device made for this organisation.
//
// Returns the ceremony when the code belongs to it, and whether this
// acceptance made it ready to rotate. Returns nil when the code belongs to no
// ceremony, which is the ordinary case for an invite that is not part of one
// and is not an error.
func (s *CoreServer) recordAcceptance(token, ownerAID, publicKey, nextPublicKey string, extra ...CeremonyExtras) (*OwnerCeremony, bool, error) {
	var more CeremonyExtras
	if len(extra) > 0 {
		more = extra[0]
	}
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()

	c, err := s.loadCeremony()
	if err != nil || c == nil {
		return nil, false, err
	}
	if c.Status != ceremonyCollecting {
		return nil, false, nil
	}

	// The token is the secret the invitee's QR code carries, so it is compared
	// in constant time: an ordinary comparison returns at the first byte that
	// differs, and how long it took tells someone guessing how much of a guess
	// was right. An empty token is nobody's.
	if token == "" {
		return nil, false, nil
	}
	found := false
	for i := range c.Invited {
		inv := &c.Invited[i]
		if inv.TokenDigest == "" || !enrolsecret.Equal(token, inv.TokenDigest) {
			continue
		}
		found = true
		if inv.Accepted() {
			// Already done. Not an error — a second scan of the same code is a
			// person checking it worked, and it must not overwrite the key they
			// already committed to.
			return nil, false, nil
		}
		if why := c.mayAcceptAs(*inv, ownerAID, publicKey); why != "" {
			return nil, false, fmt.Errorf("%s", why)
		}
		// The next key is committed to when the rotation is made, long after
		// this. One that cannot be committed to (a non-transferable key, a
		// post-quantum key in the classical place, or no key at all) is
		// refused now, while the person accepting is still there to be told.
		if _, err := iacrypto.NextKeyDigest(nextPublicKey); err != nil {
			return nil, false, fmt.Errorf("the next key sent cannot be committed to: %w", err)
		}
		if why := checkTheDigestsSent(nextPublicKey, more); why != "" {
			return nil, false, fmt.Errorf("%s", why)
		}
		if why := s.aBindingDoesNotHold(c, *inv, ownerAID, publicKey, nextPublicKey, more); why != "" {
			return nil, false, fmt.Errorf("%s", why)
		}
		if more.backupKey != nil {
			why, err := s.aBackupKeyIsAnothers(c, more.backupKey)
			if err != nil {
				return nil, false, err
			}
			if why != "" {
				return nil, false, fmt.Errorf("%w: %s", ErrRedeemMalformed, why)
			}
			c.backupKeys = append(c.backupKeys, *more.backupKey)
		}
		inv.Binding = more.Binding
		inv.NextPostQuantumDigest = more.NextPostQuantumDigest
		inv.OwnerAID = ownerAID
		inv.PublicKey = publicKey
		inv.NextPublicKey = nextPublicKey
		inv.AcceptedAt = time.Now().UTC()
		break
	}
	if !found {
		return nil, false, nil
	}
	if err := s.saveCeremony(c); err != nil {
		return nil, false, err
	}

	if len(c.Outstanding()) > 0 {
		return c, false, nil
	}
	return c, true, nil
}

// aBindingDoesNotHold is why the binding statement an owner taking part
// gives does not bind the keys they accept with to this ceremony, or "". A
// person brought in signs it with their identity's key, an owner named now
// with the key they reveal. Each owner's device checks the same before it
// signs, and refuses a rotation that lists an owner taking part with no
// statement: refusing a statement that does not hold here tells the person at
// once, rather than every owner at signing. An acceptance with none is kept,
// and goes no further than that.
func (s *CoreServer) aBindingDoesNotHold(c *OwnerCeremony, inv CeremonyInvitee, ownerAID, publicKey, nextPublicKey string, more CeremonyExtras) string {
	if more.Binding == nil {
		return ""
	}
	var st anOwnersBindingStatement
	var why string
	if inv.Existing {
		st, why = whatARevealedKeySigned(ownerAID, *more.Binding)
	} else {
		st, why = s.whatAnIdentitySigned(ownerAID, *more.Binding)
	}
	if why != "" {
		return why
	}
	organisation := ownAID(s)
	if c.Replacement != nil {
		organisation = c.Replacement.Organisation
	}
	next, err := iacrypto.NextKeyDigest(nextPublicKey)
	switch {
	case st.Organisation != organisation:
		return "the statement binds the owner keys to another organisation"
	case c.From != "" && st.PriorSAID != c.From:
		return "the statement binds the owner keys to a change from another event of this organisation's key history"
	case st.Ceremony != c.ID:
		return "the statement binds the owner keys in another ceremony"
	case err != nil || st.OwnerKey != publicKey || st.OwnerNextDigest != next ||
		st.OwnerNextPostQuantumDigest != more.NextPostQuantumDigest:
		return "the statement binds other owner keys than the ones given"
	}
	return ""
}

// mayAcceptAs is why inv may not accept as ownerAID with publicKey, or "".
func (c *OwnerCeremony) mayAcceptAs(inv CeremonyInvitee, ownerAID, publicKey string) string {
	if ownerAID == "" || publicKey == "" {
		return "an owner accepts with the owner identity and the key it takes part with"
	}
	if inv.Existing {
		if ownerAID != inv.OwnerAID {
			return fmt.Sprintf("this invitation is for the owner %s, and only that owner identity accepts it", inv.OwnerAID)
		}
		if d, err := iacrypto.NextKeyDigest(publicKey); err != nil || len(inv.Committed) == 0 || d != inv.Committed[0] {
			return "the key sent is not the one this owner committed to in the organisation's key history"
		}
		return ""
	}
	for _, r := range c.Remove {
		if r == ownerAID {
			return fmt.Sprintf("%s is being removed as an owner by this ceremony", ownerAID)
		}
	}
	for _, other := range c.Invited {
		if other.OwnerAID == ownerAID {
			return fmt.Sprintf("%s already takes part in this ceremony", ownerAID)
		}
	}
	return ""
}

// finishCeremony records the outcome of the rotation.
func (s *CoreServer) finishCeremony(status, detail, rotationSAID string) error {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()

	c, err := s.loadCeremony()
	if err != nil || c == nil {
		return err
	}
	c.Status = status
	c.Detail = detail
	c.RotationSAID = rotationSAID
	if status == ceremonyApplied {
		c.AppliedAt = time.Now().UTC()
	}
	return s.saveCeremony(c)
}

// ceremonyNow is the time the ceremony reads.
func ceremonyNow() time.Time { return ceremonyClock.get()() }

// ceremonyClock is the clock ceremonyNow reads: a setting, so a test can move it
// while a restore it began still reads it.
var ceremonyClock = settingOf(time.Now)

// aLookIsRecordedAfter is how long a recorded look stands before the next is
// written, so a phone that asks every few seconds does not rewrite the record
// every few seconds.
const aLookIsRecordedAfter = time.Minute

// noteALook records that the invite code token was used to read the ceremony,
// against the person it belongs to, if it belongs to one and the ceremony is
// under way. It never fails the read it is part of. Callers hold ceremonyMu.
func (s *CoreServer) noteALook(token string) {
	if token == "" {
		return
	}
	c, err := s.loadCeremony()
	if err != nil || c == nil || (c.Status != ceremonyCollecting && c.Status != ceremonySigning) {
		return
	}
	for i := range c.Invited {
		inv := &c.Invited[i]
		if inv.TokenDigest == "" || !enrolsecret.Equal(token, inv.TokenDigest) {
			continue
		}
		now := ceremonyNow().UTC()
		if inv.LastSeenAt != nil && now.Sub(*inv.LastSeenAt) < aLookIsRecordedAfter {
			return
		}
		inv.LastSeenAt = &now
		_ = s.saveCeremony(c)
		return
	}
}
