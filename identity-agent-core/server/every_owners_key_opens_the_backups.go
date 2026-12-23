package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/drivers"
	"identity-agent-core/volume"
)

// EVERY OWNER'S KEY OPENS THE BACKUPS.
//
// An organisation's Identity Agent seals its backups, and the owners' recovery
// slot of its encrypted volume, to a key each owner gives it, so that any one
// owner can restore the organisation's data alone (ADR-029). The founding
// owner gives theirs at the founding. Every other owner gives theirs when they
// accept an ownership ceremony, in the redeem their owner identity and their
// owner key both sign, or with no ceremony, in a statement their owner key
// signs (an_owner_gives_the_key_that_opens_the_backups.go). When a ceremony's
// rotation is made, the set of keys follows the owners it names (theBackupsFollowTheOwners):
//
//   - an owner who took part has the key they gave;
//   - an owner carried forward without taking part keeps the one recorded for
//     them;
//   - an owner the rotation no longer names has none.
//
// Then the volume's recovery slot is made again for the new set, a new copy is
// written on this device (the owners' keys are part of what a copy must hold),
// and each destination is sent a complete archive every owner now can open
// (backup.DeltaState.SealedTo).
//
// WHAT THIS DOES NOT DO is take anything back. A copy or an archive made
// before an owner was removed still opens for them, wherever it is.
//
// WHY AN OWNER'S WORD FOR THEIR OWN KEY IS ENOUGH. The machine cannot check
// that the key comes from that owner's root; that needs the root. The redeem
// proves which owner gave it, and a wrong one keeps only that owner from
// opening the backups. What one owner could do to the others is refused when
// they accept: a key nothing can be sealed to, which would stop every backup
// (backup.CanBeSealedTo), and a key or owner bytes that are another owner's
// (aBackupKeyIsAnothers).

// ownersBackupKeysFile says which owner gave each key this Identity Agent
// seals its backups to, so that the key of an owner who is removed can be told
// from the rest. The keys in use are the backup configuration's; an entry here
// whose key is not among them says nothing. It is a file of the data
// directory, so an archive carries it and a restored machine still knows.
const ownersBackupKeysFile = backup.OwnersKeysFile

// anOwnersBackupKey is the key one owner gave for the backups to be sealed to,
// with the bytes of the owner identity it belongs to.
type anOwnersBackupKey struct {
	OwnerAID      string `json:"owner_aid"`
	PublicKeyB64  string `json:"public_key_b64"`
	OwnerBytesB64 string `json:"owner_bytes_b64,omitempty"`
}

// theBackupKeyOf is the backup key an acceptance gives, or nil for none.
func theBackupKeyOf(a SignerAcceptance) *anOwnersBackupKey {
	if a.BackupSealPublicKeyB64 == "" {
		return nil
	}
	return &anOwnersBackupKey{OwnerAID: a.PairwiseAID, PublicKeyB64: a.BackupSealPublicKeyB64,
		OwnerBytesB64: a.BackupSealOwnerBytesB64}
}

// recordAnOwnersBackupKeys records the keys one owner gave as the ones this
// Identity Agent seals its backups to, and whose they are: at a founding, and
// where a machine is replaced, there is one owner to seal to.
func (s *CoreServer) recordAnOwnersBackupKeys(ownerAID string, keysB64, ownerBytesB64 []string) error {
	keys := make([]anOwnersBackupKey, len(keysB64))
	for i, k := range keysB64 {
		keys[i] = anOwnersBackupKey{OwnerAID: ownerAID, PublicKeyB64: k}
		if i < len(ownerBytesB64) {
			keys[i].OwnerBytesB64 = ownerBytesB64[i]
		}
	}
	// The lists as they came, so a count that does not match is refused there.
	if err := s.recordBackupSealKeys(keysB64, ownerBytesB64); err != nil {
		return err
	}
	return s.recordWhoseBackupKeysTheyAre(keys)
}

func (s *CoreServer) recordWhoseBackupKeysTheyAre(keys []anOwnersBackupKey) error {
	raw, err := json.MarshalIndent(keys, "", "  ")
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.DataDir, ownersBackupKeysFile), raw, 0o600)
}

// theOwnersBackupKeys is each key this Identity Agent seals its backups to,
// with the owner who gave it. OwnerAID is empty where that is not known.
//
// A machine founded before owners were recorded beside their keys holds one
// key, given by the owner it was sealed to in the same act, so a single key
// with no owner recorded is that owner's.
func (s *CoreServer) theOwnersBackupKeys() ([]anOwnersBackupKey, error) {
	keys, err := s.theBackupKeysAsWritten()
	if err == nil && len(keys) == 1 && keys[0].OwnerAID == "" {
		if sealed, err := s.sealedOwnerAuthority(); err == nil {
			keys[0].OwnerAID = sealed.AID
		}
	}
	return keys, err
}

// theBackupKeysAsWritten is theOwnersBackupKeys where a key whose owner is not
// written down has none, a single one included.
func (s *CoreServer) theBackupKeysAsWritten() ([]anOwnersBackupKey, error) {
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return nil, fmt.Errorf("load backup config: %w", err)
	}
	var recorded []anOwnersBackupKey
	raw, err := os.ReadFile(filepath.Join(s.DataDir, ownersBackupKeysFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, fmt.Errorf("whose backup keys these are cannot be read: %w", err)
	default:
		if err := json.Unmarshal(raw, &recorded); err != nil {
			return nil, fmt.Errorf("whose backup keys these are is unreadable: %w", err)
		}
	}
	keys := make([]anOwnersBackupKey, len(cfg.SealToPublicKeysB64))
	for i, k := range cfg.SealToPublicKeysB64 {
		keys[i].PublicKeyB64 = k
		if i < len(cfg.SealToOwnerBytesB64) {
			keys[i].OwnerBytesB64 = cfg.SealToOwnerBytesB64[i]
		}
		for _, r := range recorded {
			if r.PublicKeyB64 == k {
				keys[i].OwnerAID = r.OwnerAID
			}
		}
	}
	return keys, nil
}

// aBackupKeyIsAnothers is why the backup key an owner gives when they accept
// c may not be taken, or "": the key, or the owner bytes beside it, are ones
// another owner gave. The bytes are in the clear in every archive's header, so
// anybody who has seen one could give them; two entries with the same bytes
// are refused in an archive (backup.CheckSealOwnerBytes), so taking them would
// stop the backups of every owner. Callers hold ceremonyMu.
func (s *CoreServer) aBackupKeyIsAnothers(c *OwnerCeremony, given *anOwnersBackupKey) (string, error) {
	recorded, err := s.theOwnersBackupKeys()
	if err != nil {
		return "", err
	}
	hasAnother := slices.ContainsFunc(recorded, func(k anOwnersBackupKey) bool {
		return k.OwnerAID == given.OwnerAID && k.PublicKeyB64 != given.PublicKeyB64
	})
	for _, k := range slices.Concat(recorded, theClaimersBackupKeys(c), c.backupKeys) {
		sameKey := k.PublicKeyB64 == given.PublicKeyB64
		sameBytes := given.OwnerBytesB64 != "" && k.OwnerBytesB64 == given.OwnerBytesB64
		// Where whose it is is not known, the same key with the same bytes is
		// taken as this owner giving theirs again, unless another is recorded
		// for them: one device makes one key for one owner identity.
		theirs := k.OwnerAID == given.OwnerAID || (k.OwnerAID == "" && sameKey && sameBytes && !hasAnother)
		if !theirs && (sameKey || sameBytes) {
			whose := "the owner " + k.OwnerAID
			if k.OwnerAID == "" {
				whose = "an owner whose name is not recorded"
			}
			return "the backup key or the owner bytes given are the ones " + whose + " gave: each owner gives a key of their own", nil
		}
	}
	return "", nil
}

// theClaimersBackupKeys are the keys the owner who asked for a replacement gave
// with the request, recorded only once the rotation is made; none where c
// replaces no machine.
func theClaimersBackupKeys(c *OwnerCeremony) (keys []anOwnersBackupKey) {
	rp := c.Replacement
	if rp == nil {
		return nil
	}
	for i, k := range rp.BackupSealPublicKeysB64 {
		keys = append(keys, anOwnersBackupKey{OwnerAID: rp.Claimer, PublicKeyB64: k, OwnerBytesB64: rp.BackupSealOwnerBytesB64[i]})
	}
	return keys
}

// theBackupKeysAfter is the set of keys to seal to once c's rotation is made,
// in the order c lists its owners, and the owners among them who have none.
func theBackupKeysAfter(c *OwnerCeremony, recorded []anOwnersBackupKey) (keys []anOwnersBackupKey, without []string) {
	// Every owner the rotation names has an entry in Invited, a carried one
	// too, and nobody it removes does.
	for _, inv := range c.Invited {
		theirs := func(from []anOwnersBackupKey) (of []anOwnersBackupKey) {
			for _, k := range from {
				if k.OwnerAID == inv.OwnerAID {
					of = append(of, k)
				}
			}
			return of
		}
		of := theirs(c.backupKeys)
		if len(of) == 0 {
			of = theirs(recorded)
		}
		if len(of) == 0 {
			without = append(without, inv.OwnerAID)
		}
		keys = append(keys, of...)
	}
	// A key whose owner is not known is kept while it cannot be that of an
	// owner being removed: dropping it could leave out an owner who stays.
	for _, k := range recorded {
		if k.OwnerAID != "" || slices.ContainsFunc(keys, func(have anOwnersBackupKey) bool {
			return have.PublicKeyB64 == k.PublicKeyB64
		}) {
			continue
		}
		everyRemovedOwnersIsKnown := !slices.ContainsFunc(c.Remove, func(aid string) bool {
			return !slices.ContainsFunc(recorded, func(r anOwnersBackupKey) bool { return r.OwnerAID == aid })
		})
		if everyRemovedOwnersIsKnown {
			keys = append(keys, k)
		}
	}
	return roomForEveryOwner(keys), without
}

// roomForEveryOwner is keys, or, where they are more than the volume's
// recovery record has room for, the first of each owner's. The founding owner,
// and the owner who asked for a replacement, send a list.
func roomForEveryOwner(keys []anOwnersBackupKey) []anOwnersBackupKey {
	if len(keys) <= volume.MostOwnerKeys {
		return keys
	}
	seen := map[string]bool{}
	return slices.DeleteFunc(slices.Clone(keys), func(k anOwnersBackupKey) bool {
		again := seen[k.OwnerAID]
		seen[k.OwnerAID] = true
		return again
	})
}

// theKeysOfOwnersNow is keys without those of anybody the key log no longer
// names as an owner, for owners the log names now:
//
//   - while none of owners has a key, every key stays: with none the machine
//     would write no backup at all;
//   - once one has, a key of somebody who is not among them goes;
//   - a key whose owner is not known stays until every one of owners has a
//     key, since until then it could be theirs.
func theKeysOfOwnersNow(keys []anOwnersBackupKey, owners []string) []anOwnersBackupKey {
	has := func(aid string) bool {
		return slices.ContainsFunc(keys, func(k anOwnersBackupKey) bool { return k.OwnerAID == aid })
	}
	if !slices.ContainsFunc(owners, has) {
		return keys
	}
	everyOwnerHasOne := !slices.ContainsFunc(owners, func(aid string) bool { return !has(aid) })
	return slices.DeleteFunc(slices.Clone(keys), func(k anOwnersBackupKey) bool {
		if k.OwnerAID == "" {
			return everyOwnerHasOne
		}
		return !slices.Contains(owners, k.OwnerAID)
	})
}

// theKeyLogKeptHere is aid's key log as this device keeps it, and its newest
// establishment event.
func (s *CoreServer) theKeyLogKeptHere(aid string) (kel []map[string]interface{}, newest *keri.Event, err error) {
	events, err := s.DataStore.GetEvents(aid)
	if err != nil {
		return nil, nil, err
	}
	_, kel, newest, err = theLogOf(ownLogForVerification(events))
	return kel, newest, err
}

// theRestoredVolumeOpensForTheOwnersNow gives the owners a way into the volume
// of a machine whose restore is about to go live, made by a ceremony or by one
// owner alone. The key log is the witnessed one by now, so a former owner's key
// the archive brought back goes first, and gets no way in and no backup.
func (s *CoreServer) theRestoredVolumeOpensForTheOwnersNow(_, _ []string) error {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	if err := s.noFormerOwnerIsSealedTo(); err != nil {
		return err
	}
	cfg, err := s.backupService().LoadConfig()
	if err != nil {
		return err
	}
	// Dropping a key has the slot made again beside this.
	s.volumeRecoveryMu.Lock()
	defer s.volumeRecoveryMu.Unlock()
	return s.addVolumeRecovery(cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64)
}

// noFormerOwnerIsSealedTo drops the key of anybody the key log no longer names
// from the ones the backups are sealed to (theKeysOfOwnersNow). It runs at
// every start and before a restore goes live, so a key an older archive
// brought back goes without anybody asking; taking an owner's key does the
// same in one write. Callers hold ceremonyMu.
func (s *CoreServer) noFormerOwnerIsSealedTo() error {
	recorded, owners, err := s.theOwnersAndTheirBackupKeys()
	if err != nil {
		return err
	}
	keys := theKeysOfOwnersNow(recorded, owners)
	if len(keys) == len(recorded) {
		return nil
	}
	return s.sealTheBackupsTo(keys, recorded)
}

// theOwnersAndTheirBackupKeys is each key the backups are sealed to, and the
// owners this device's key log names now: none where it holds no identity.
func (s *CoreServer) theOwnersAndTheirBackupKeys() (recorded []anOwnersBackupKey, owners []string, err error) {
	if recorded, err = s.theOwnersBackupKeys(); err != nil {
		return nil, nil, err
	}
	aid := ownAID(s)
	if aid == "" {
		return recorded, nil, nil
	}
	kel, _, err := s.theKeyLogKeptHere(aid)
	if err != nil {
		return nil, nil, fmt.Errorf("the key log cannot be read: %w", err)
	}
	owners, err = drivers.OwnersFromKEL(kel)
	return recorded, owners, err
}

// OwnersBackupKeysStatus is what GET /api/owners/ says, beside the owners, of
// whom the backups are sealed to.
type OwnersBackupKeysStatus struct {
	// WithoutAKey are the owners who have given no key, and so cannot open
	// the backups. Each gives one by scanning a code (action 11).
	WithoutAKey []string `json:"without_a_key"`
	// SealedToAFormerOwner is SealedToAFormerOwnerSays while that is so, and
	// empty otherwise: it ends once an owner who stays has given a key.
	SealedToAFormerOwner string `json:"sealed_to_a_former_owner,omitempty"`
}

// SealedToAFormerOwnerSays is what status says while a key of somebody the key
// log no longer names is in use.
const SealedToAFormerOwnerSays = "backups are still sealed to a key of somebody who is no longer an owner"

// whomTheBackupsAreSealedTo is OwnersBackupKeysStatus now, or nil where this
// Identity Agent's key log names no owner.
func (s *CoreServer) whomTheBackupsAreSealedTo() (*OwnersBackupKeysStatus, error) {
	recorded, owners, err := s.theOwnersAndTheirBackupKeys()
	if err != nil || len(owners) == 0 {
		return nil, err
	}
	st := &OwnersBackupKeysStatus{WithoutAKey: []string{}}
	for _, aid := range owners {
		if !slices.ContainsFunc(recorded, func(k anOwnersBackupKey) bool { return k.OwnerAID == aid }) {
			st.WithoutAKey = append(st.WithoutAKey, aid)
		}
	}
	if slices.ContainsFunc(recorded, func(k anOwnersBackupKey) bool {
		return k.OwnerAID != "" && !slices.Contains(owners, k.OwnerAID)
	}) {
		st.SealedToAFormerOwner = SealedToAFormerOwnerSays
	}
	return st, nil
}

// theBackupsFollowTheOwners makes the keys this Identity Agent seals its
// backups to those of the owners c's rotation names, once it is made. The
// keys the owners gave stay with the ceremony until that is recorded, so a
// machine that stops in between does it when it next starts. Nothing here
// undoes a rotation that stands. Callers hold ceremonyMu.
func (s *CoreServer) theBackupsFollowTheOwners(c *OwnerCeremony) {
	if c.Status != ceremonyApplied || c.backupsFollowed {
		return
	}
	// A restore's ceremony names the owners the archive already does, and the
	// restore sets the keys (theRestoredVolumeOpensForTheOwnersNow).
	if c.Restore == nil {
		if err := s.recordTheBackupKeysAfter(c); err != nil {
			log.Printf("[ceremony] WARNING: the owners changed, and the keys this Identity Agent's backups are sealed to "+
				"could not be changed with them (%v); it is tried again when this Identity Agent next starts", err)
			return
		}
	}
	c.backupKeys, c.backupsFollowed = nil, true
	if err := s.saveCeremony(c); err != nil {
		log.Printf("[ceremony] the owners' backup keys are recorded, and the ceremony still lists them: %v", err)
	}
}

func (s *CoreServer) recordTheBackupKeysAfter(c *OwnerCeremony) error {
	recorded, err := s.theOwnersBackupKeys()
	if err != nil {
		return err
	}
	if len(recorded) == 0 {
		// A replacing machine that stopped as it recorded the identity.
		recorded = theClaimersBackupKeys(c)
	}
	keys, without := theBackupKeysAfter(c, recorded)
	if len(without) > 0 {
		log.Printf("[ceremony] WARNING: no backup key is known for %s, who cannot open this Identity Agent's backups "+
			"until they give one", strings.Join(without, ", "))
	}
	if len(keys) == 0 {
		// Nothing is sealed to nobody: with no key the machine would write no
		// backup at all, so the ones it has stay.
		if len(recorded) > 0 {
			log.Printf("[ceremony] WARNING: none of this Identity Agent's owners has given a backup key, so its backups " +
				"stay sealed to the keys they were sealed to before")
		}
		return nil
	}
	return s.sealTheBackupsTo(keys, recorded)
}

// sealTheBackupsTo makes keys the ones the backups are sealed to, in place of
// recorded, and has everything sealed to them made again where that changes.
//
// Whose each key is goes first, the ones in use until then included: an entry
// whose key is not in use says nothing, so a machine that stops between the
// two writes still knows whose its keys are, and counts none as given that it
// does not seal to.
func (s *CoreServer) sealTheBackupsTo(keys, recorded []anOwnersBackupKey) error {
	whose := slices.DeleteFunc(slices.Clone(recorded), func(r anOwnersBackupKey) bool {
		return slices.ContainsFunc(keys, func(k anOwnersBackupKey) bool { return k.PublicKeyB64 == r.PublicKeyB64 })
	})
	if err := s.recordWhoseBackupKeysTheyAre(append(whose, keys...)); err != nil {
		return err
	}
	var pubs, ownerBytes []string
	for _, k := range keys {
		pubs, ownerBytes = append(pubs, k.PublicKeyB64), append(ownerBytes, k.OwnerBytesB64)
	}
	before, err := s.backupService().LoadConfig()
	if err != nil {
		return err
	}
	if err := s.recordBackupSealKeys(pubs, ownerBytes); err != nil {
		return err
	}
	after, err := s.backupService().LoadConfig()
	if err != nil {
		return err
	}
	if after.WhoItSealsTo() == before.WhoItSealsTo() {
		return nil
	}
	log.Printf("[backup] this Identity Agent's backups are now sealed to %d owners' keys", len(keys))
	s.compareTheCopyOnThisDeviceSoon()
	s.notifyBackupEvent(backup.EventOwnersChanged)
	s.theOwnersKeepAWayIntoTheVolumeInBackground()
	return nil
}

// finishGivingTheBackupsToTheOwners finishes, at a start, what a machine that
// stopped after an ownership ceremony was made had not recorded, and drops the
// key of a former owner.
func (s *CoreServer) finishGivingTheBackupsToTheOwners() {
	ceremonyMu.Lock()
	defer ceremonyMu.Unlock()
	if c, err := s.loadCeremony(); err == nil && c != nil {
		if err := s.finishWhatACeremonyLeft(c); err != nil {
			log.Printf("[ceremony] WARNING: what the last ownership ceremony left is not finished: %v", err)
			return
		}
	}
	if err := s.noFormerOwnerIsSealedTo(); err != nil {
		log.Printf("[backup] WARNING: whether the backups are sealed to a former owner could not be told: %v", err)
	}
}
