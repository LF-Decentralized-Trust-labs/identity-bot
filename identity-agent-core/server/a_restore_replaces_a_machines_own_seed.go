package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/backup"
	"identity-agent-core/devicekind"
	"identity-agent-core/iacrypto"
	"identity-agent-core/relay"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
	"identity-agent-core/vault"
)

// A restore replaces the seed a machine made for itself (act 3 of the three
// by which a root seed reaches a device, ADR-029 Amendment 10).
//
// A machine that waits to be owned made a seed at its first start, enrolled
// at its URL relay with it and may have offered itself. A restore then brings
// the seed of the identity being restored, which is a different seed. In the
// same act, before the new seed is stored, the machine drops everything the
// old seed made (setAsideWhatThisMachinesSeedMade): the pairing offer, every
// identifier it minted and published, the relay enrolment, and the credential
// vault sealed under its key. A founding under way is not among them: a
// machine being founded is refused a restore, and the act refuses too.
//
// Dropped is not yet given up. Until the restore is live it can still be put
// back, and the machine has to stay reachable where its owner expects it. So
// what was on disk is set aside in one directory and not deleted, and the
// relay session on the old enrolment keeps running:
//
//   - When the restore is live (giveUpWhatWasSetAside), the old enrolment's
//     addresses are given back to the relay, what was set aside is deleted,
//     and the machine enrols from the seed it now holds.
//   - When the restore is put back (takeUpWhatWasSetAside), the old seed is
//     back with the rest, so what was set aside is moved back and used again.
//
// The key a restore's own offer was attested with is not among these: it is
// kept with the restore exchange, apart from the root seed.

// setAsideDirName is where what a machine's own seed made is kept while a
// restore that replaced that seed can still be put back. A backup never
// carries it (backup.SetAsideByARestoreDir).
const setAsideDirName = backup.SetAsideByARestoreDir

// setAsideRecord says what was set aside, and for which restore.
type setAsideRecord struct {
	// Session is the recovery session the seed was replaced for, or empty.
	Session string `json:"session,omitempty"`
	At      string `json:"at"`
	// Relays are the relay enrolments made from the replaced seed.
	Relays []setAsideRelay `json:"relays,omitempty"`
	// Files are the other files set aside, by their name in the data
	// directory.
	Files []string `json:"files,omitempty"`
	// OwnKey is the public key the replaced seed derives as an identity's
	// first key. It tells, after a stop, whether the seed stored now is still
	// the one that made what is set aside. A public key, never the seed.
	OwnKey string `json:"own_key"`
}

// setAsideRelay is one relay enrolment made from the replaced seed: its
// record, and its enrolment key held under this machine's hardware wrapper.
// The key is kept because the seed that derives it is gone, and the address
// can only be given back by the identifier that holds it.
type setAsideRelay struct {
	File    string                `json:"file"`
	Record  storedRelayEnrollment `json:"record"`
	KeyHeld []byte                `json:"key_held"`
}

const setAsideKeyName = "relay-enrolment-set-aside"

func (s *CoreServer) setAsideDir() string { return filepath.Join(s.DataDir, setAsideDirName) }

// whatIsSetAside reads the set-aside record. found is false where nothing is
// set aside.
func (s *CoreServer) whatIsSetAside() (rec *setAsideRecord, found bool, err error) {
	raw, err := os.ReadFile(filepath.Join(s.setAsideDir(), "record.json"))
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	rec = &setAsideRecord{}
	if err := json.Unmarshal(raw, rec); err != nil {
		return nil, false, fmt.Errorf("what a restore set aside cannot be read: %w", err)
	}
	return rec, true, nil
}

// setAsideWhatThisMachinesSeedMade drops everything the seed this machine
// made for itself made, keeping what was on disk apart so a put-back can take
// it up again. It is called by the act that replaces that seed, before the
// new one is stored, while the old seed is still the one stored. An error
// leaves the seed as it was.
//
// It refuses on anything but a machine that waits to be owned and holds no
// identity: a seed is replaced nowhere else.
func (s *CoreServer) setAsideWhatThisMachinesSeedMade(sessionID string) error {
	if s.deviceKind() != devicekind.Machine {
		return fmt.Errorf("a root seed is replaced only on a machine that waits to be owned, and this is %s", s.deviceKind())
	}
	if s.DataStore == nil {
		return errors.New("this Identity Agent has no store to tell whether it holds an identity")
	}
	if id, err := s.DataStore.GetIdentity(); err != nil {
		return fmt.Errorf("whether this machine holds an identity could not be read: %w", err)
	} else if id != nil && id.AID != "" {
		return errors.New("this machine holds an identity, whose keys its seed makes")
	}
	old, err := secureenclave.LoadRootSeed(s.DataDir)
	if err != nil {
		return fmt.Errorf("the seed being replaced could not be read: %w", err)
	}
	ownKey, err := theFirstKeyOf(old)
	if err != nil {
		return fmt.Errorf("the seed being replaced could not be told apart from the one that replaces it: %w", err)
	}
	if left, found, err := s.whatIsSetAside(); err != nil {
		return err
	} else if found {
		// What is set aside while the seed stored is still the one that made
		// it is what an act left that stopped before it replaced the seed.
		// It is taken up again, and this act starts afresh. Anything else
		// belongs to a restore that replaced the seed and has neither
		// finished nor been put back.
		if left.OwnKey == "" || left.OwnKey != ownKey {
			return errors.New("what an earlier restore set aside is still here; that restore is finished or put back first")
		}
		s.takeUpWhatWasSetAsideHere()
	}

	// No founding begins, and no relay enrolment is made, while what the old
	// seed made is being dropped.
	foundingMu.Lock()
	defer foundingMu.Unlock()
	s.relayEnrolMu.Lock()
	defer s.relayEnrolMu.Unlock()

	// A founding under way was begun with keys from the seed being replaced,
	// and its prepared event and salt cannot be set aside and taken up again
	// like a file. So the seed is not replaced while one is: a restore is
	// refused on a machine being founded before it starts, and this holds the
	// same line where the act itself is reached. Nothing of a founding is
	// ever ended here.
	if ex, err := s.DataStore.LiveFoundingExchange(); err == nil {
		return fmt.Errorf("a founding of this machine is under way (exchange %s), and its seed is not replaced "+
			"until that founding is finished or cancelled", ex.ID)
	} else if !errors.Is(err, store.ErrNoSuchExchange) {
		return fmt.Errorf("whether a founding is under way could not be read: %w", err)
	}

	dir := s.setAsideDir()
	if err := os.MkdirAll(filepath.Join(dir, "files"), 0o700); err != nil {
		return fmt.Errorf("make room to set aside what this machine's seed made: %w", err)
	}
	rec := setAsideRecord{Session: sessionID, At: time.Now().UTC().Format(time.RFC3339), OwnKey: ownKey}

	s.relayRecordMu.Lock()
	for _, kind := range []relayKind{privateRelay, publicRelay} {
		stored, found, err := loadRelayEnrollment(s.DataDir, kind.record)
		if err != nil || !found {
			// One that cannot be read is moved aside as a file below, and is
			// found unusable by whatever reads it next.
			continue
		}
		key, err := relayEnrolmentSeed(old, stored)
		if err != nil {
			s.relayRecordMu.Unlock()
			return fmt.Errorf("derive the %s relay enrolment's key to set it aside: %w", kind.mode, err)
		}
		held, err := secureenclave.KeyToHoldUnderTheWrapper(s.DataDir, setAsideKeyName, key)
		clear(key)
		if err != nil {
			s.relayRecordMu.Unlock()
			return fmt.Errorf("hold the %s relay enrolment's key to set it aside: %w", kind.mode, err)
		}
		rec.Relays = append(rec.Relays, setAsideRelay{File: kind.record, Record: *stored, KeyHeld: held})
	}
	s.relayRecordMu.Unlock()

	// The record is written before anything is moved: a stop after this and
	// before the seed is replaced leaves a record naming files that are still
	// in place, which taking up again handles.
	// The credential vault's file is among them: it is sealed under a key the
	// old seed derives, and no key of the restored seed opens it.
	// The witnessing key and the log signer's key were made under the old
	// seed too: no archive carries either, so the machine's own would
	// otherwise survive the seed it no longer derives from.
	for _, name := range []string{relayEnrollmentFileName, publicRelayEnrollmentFileName, pairwiseFile, pairingOfferFileName, vault.FileName,
		store.WitnessingKeyFile, invocationSignerKeyFile} {
		if _, err := os.Stat(filepath.Join(s.DataDir, name)); err == nil {
			rec.Files = append(rec.Files, name)
		}
	}
	body, _ := json.Marshal(rec)
	if err := atomicfile.Write(filepath.Join(dir, "record.json"), body, 0o600); err != nil {
		return fmt.Errorf("record what is set aside: %w", err)
	}
	s.relayRecordMu.Lock()
	s.pairwiseFileMu.Lock()
	for _, name := range rec.Files {
		if err := os.Rename(filepath.Join(s.DataDir, name), filepath.Join(dir, "files", name)); err != nil && !os.IsNotExist(err) {
			s.pairwiseFileMu.Unlock()
			s.relayRecordMu.Unlock()
			return fmt.Errorf("set %s aside: %w", name, err)
		}
	}
	s.pairwiseFileMu.Unlock()
	s.relayRecordMu.Unlock()

	// What this process holds from the old seed. The relay session keeps
	// running on the enrolment key it was given, so the machine stays
	// reachable where its owner expects it; its identifier stays published
	// for as long, and nothing else the old seed minted does but the key log
	// of an owner identity, served while the store keeps it. The vault's
	// key is forgotten once the new seed is stored, by the restore itself
	// (recovery.Service.TheRootSeedChanged).
	pairingOnce.Lock()
	pairingOnce.offer = nil
	pairingOnce.Unlock()
	s.forgetPublishedPairwise()
	for _, r := range rec.Relays {
		s.registerPairwiseKey(r.Record.AID, r.Record.PublicKey)
		if len(r.Record.KEL) > 0 {
			s.registerPairwiseKEL(r.Record.AID, r.Record.KEL)
		}
	}
	log.Printf("[restore] what this machine's own seed made is set aside: the seed is being replaced by a restored identity's")
	return nil
}

// theRelayEnrolmentSetAside is the enrolment a restore set aside for kind at
// base, with its key, or nil where there is none.
func (s *CoreServer) theRelayEnrolmentSetAside(kind relayKind, base string) *relayEnrolment {
	rec, found, err := s.whatIsSetAside()
	if err != nil || !found {
		return nil
	}
	for _, r := range rec.Relays {
		if r.File != kind.record || r.Record.BaseURL != base {
			continue
		}
		key, _, err := secureenclave.OpenKeyHeldUnderTheWrapper(setAsideKeyName, r.KeyHeld)
		if err != nil {
			log.Printf("[relay] the %s enrolment a restore set aside cannot be used, its key does not open: %v", kind.mode, err)
			return nil
		}
		stream, err := signedInceptionKEL(r.Record.AID, r.Record.KEL, key)
		if err != nil {
			log.Printf("[relay] the %s enrolment a restore set aside cannot be used: %v", kind.mode, err)
			return nil
		}
		s.registerPairwiseKey(r.Record.AID, r.Record.PublicKey)
		if len(r.Record.KEL) > 0 {
			s.registerPairwiseKEL(r.Record.AID, r.Record.KEL)
		}
		return &relayEnrolment{record: r.Record, seed: key, kel: stream}
	}
	return nil
}

// giveUpWhatWasSetAside is run once the restore that replaced this machine's
// own seed is live. The addresses the replaced seed's enrolment holds are
// given back to the relay, what was set aside is deleted, and the machine
// enrols again from the seed it now holds. Called with no lock held: ending a
// relay session waits for it.
//
// A relay that cannot be reached keeps the old address reserved for an
// enrolment that no longer exists.
func (s *CoreServer) giveUpWhatWasSetAside() {
	if s.giveUpWhatWasSetAsideOn(s.currentRelay()) {
		s.startTheRelayAgain()
	}
}

// giveUpWhatWasSetAsideOn is giveUpWhatWasSetAside without the relay started
// again: rm is the relay session running, or nil where none is. It reports
// whether anything was set aside.
func (s *CoreServer) giveUpWhatWasSetAsideOn(rm *relay.Manager) bool {
	rec, found, err := s.whatIsSetAside()
	if err != nil {
		log.Printf("[restore] what the restore set aside could not be read, so it was not given up: %v", err)
		return false
	}
	if !found {
		return false
	}
	setAside := map[string]bool{}
	for _, r := range rec.Relays {
		setAside[r.Record.AID] = true
	}
	if rm != nil && setAside[rm.Config().EnrollmentAID] {
		ctx, cancel := context.WithTimeout(s.backgroundContext(), 3*time.Second)
		for _, a := range rm.Allocations() {
			if err := rm.Release(ctx, a.Label); err != nil {
				log.Printf("[relay] an address of the enrolment the restore replaced was not given back: %v", err)
			}
		}
		cancel()
	} else if len(rec.Relays) > 0 {
		log.Printf("[relay] no session is running on the enrolment the restore replaced, so its address " +
			"was not given back and stays reserved at the relay")
	}
	if err := os.RemoveAll(s.setAsideDir()); err != nil {
		log.Printf("[restore] what the restore set aside could not be removed: %v", err)
	}
	// The restored identity's own published identifiers, which its archive
	// brought, replace the ones the old seed minted.
	s.forgetPublishedPairwise()
	s.restoreMintedPairwise()
	log.Printf("[restore] the restore is live: what this machine's replaced seed made is given up")
	return true
}

// takeUpWhatWasSetAside is run once a restore that replaced this machine's
// own seed has been put back: the old seed is stored again, so what it made
// is moved back and used again. Where nothing was set aside, the identifiers a
// start had published from the restore's files are published no longer.
func (s *CoreServer) takeUpWhatWasSetAside() {
	if s.takeUpWhatWasSetAsideHere() {
		s.startTheRelayAgain()
		return
	}
	s.forgetPublishedPairwise()
	s.restoreMintedPairwise()
}

// takeUpWhatWasSetAsideHere is takeUpWhatWasSetAside without the relay
// started again. It reports whether anything was set aside.
func (s *CoreServer) takeUpWhatWasSetAsideHere() bool {
	rec, found, err := s.whatIsSetAside()
	if err != nil {
		log.Printf("[restore] what the restore set aside could not be read, so it was not taken up again: %v", err)
		return false
	}
	if !found {
		return false
	}
	dir := s.setAsideDir()
	s.relayRecordMu.Lock()
	s.pairwiseFileMu.Lock()
	for _, name := range rec.Files {
		from := filepath.Join(dir, "files", name)
		if _, err := os.Stat(from); err != nil {
			continue // never moved: the act stopped before it, and the file is in place
		}
		if err := os.Rename(from, filepath.Join(s.DataDir, name)); err != nil {
			log.Printf("[restore] %s, set aside by the restore, could not be put back: %v", name, err)
		}
	}
	s.pairwiseFileMu.Unlock()
	s.relayRecordMu.Unlock()
	if err := os.RemoveAll(dir); err != nil {
		log.Printf("[restore] what the restore set aside could not be removed: %v", err)
	}
	// The credential vault's file is back with the rest. What the vault held
	// in memory under the restored seed is forgotten by the put-back itself,
	// once this returns (recovery.Service.TheRootSeedChanged).
	s.forgetPublishedPairwise()
	s.restoreMintedPairwise()
	s.restorePairingOffer()
	log.Printf("[restore] the restore was put back: what this machine's own seed made is taken up again")
	return true
}

// theFirstKeyOf is the public key seed derives as an identity's first key.
func theFirstKeyOf(seed []byte) (string, error) {
	key, err := deviceFoundingPath.SigningSeed(seed, 0)
	if err != nil {
		return "", err
	}
	defer clear(key)
	return iacrypto.VerkeyQB64(ed25519.NewKeyFromSeed(key).Public().(ed25519.PublicKey)), nil
}

// settleWhatARestoreSetAside is run at start. A restore that replaced this
// machine's seed sets aside what the old seed made, and gives it up or takes
// it up again when it finishes or is put back. Where the process stopped in
// between, what was set aside is still there and nothing would ever settle
// it. So, where no restore is still under way:
//
//   - The seed stored is still the one that made it: the process stopped
//     after setting it aside and before the seed was replaced. It is taken up
//     again, and the machine is as it was.
//   - The seed stored is the restored one and the machine holds the restored
//     identity: the restore went live and the process stopped before it gave
//     the old seed's things up. They are given up now. No session is running
//     on the old enrolment at start, so its address is not given back to the
//     relay and stays reserved there.
//
// A restore still under way settles it itself when it finishes or is put
// back, and anything else is left as it is and said. No relay session is
// started or asked for here: the start that calls this starts the relay
// after it, from what is then recorded.
func (s *CoreServer) settleWhatARestoreSetAside() {
	rec, found, err := s.whatIsSetAside()
	if err != nil {
		log.Printf("[restore] what a restore set aside could not be read at start, and is left: %v", err)
		return
	}
	if !found || s.aRecoveryIsNotYetLive() {
		return
	}
	stillTheOldSeed := false
	if seed, err := secureenclave.LoadRootSeed(s.DataDir); err == nil {
		key, kerr := theFirstKeyOf(seed)
		stillTheOldSeed = kerr == nil && rec.OwnKey != "" && key == rec.OwnKey
	}
	switch {
	case stillTheOldSeed:
		log.Printf("[restore] a restore set this machine's own things aside and stopped before it replaced the seed")
		s.takeUpWhatWasSetAsideHere()
	case !s.unclaimed():
		log.Printf("[restore] a restore went live and stopped before it gave up what the replaced seed made")
		s.giveUpWhatWasSetAsideOn(nil)
	default:
		log.Printf("[restore] what a restore set aside is left as it is: this machine holds a restored seed, no " +
			"identity, and no restore under way")
	}
}

// startTheRelayAgain ends the relay session that is running, or still
// starting, and starts one from what is recorded now.
func (s *CoreServer) startTheRelayAgain() {
	s.nextRelayGeneration()
	s.mu.Lock()
	running := s.running
	s.mu.Unlock()
	if running {
		s.runSeedWork(func(ctx context.Context, _ <-chan struct{}) { s.startRelayUnder(ctx) })
	}
}

// aRestoreSetSomethingAside reports whether a restore that replaced this
// machine's own seed has neither finished nor been put back.
func (s *CoreServer) aRestoreSetSomethingAside() bool {
	_, found, err := s.whatIsSetAside()
	return found || err != nil
}
