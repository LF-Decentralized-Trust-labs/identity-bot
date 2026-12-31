package backup

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"identity-agent-core/keysetfiles"
)

// A copy kept on the device holds what the device holds.
//
// Some of what an Identity Agent holds comes back from nothing but a backup
// (store/what_only_a_backup_brings_back.go): an owner identity, a contact's
// own identifier, the identity's own key path. Some of it is kept in files of
// the data directory and not in the store (filesOnlyABackupBringsBack). On an
// Identity Agent with owners there is one thing more: the owners' keys its
// archives are sealed to. An archive made before an owner was added cannot be
// opened by that owner, and one made before an owner was removed still can be
// by them.
//
// So a copy made before any of that changed is behind, however recent it is,
// and a device restored from it is not the device that was lost. The rule:
//
//  1. What a copy must hold is named by a marker, a digest over all of the
//     above. It changes exactly when any of it does.
//  2. Each copy the export route writes on this device is recorded with the
//     marker read just before it was made. Read before, never after: a change
//     that lands while the copy is made then leaves a copy recorded as older
//     than it is, which costs one more copy, and never one recorded as newer
//     than it is.
//  3. The newest copy on the device is behind when its marker is not the
//     marker now. A copy with no marker recorded is behind (rule 6).
//  4. A copy that is behind is replaced without anybody asking: the Identity
//     Agent writes a new one as soon as it sees the change
//     (server/a_copy_is_made_when_what_it_must_hold_changes.go), and status
//     says so until it has, so a front end never offers a person a copy that
//     is behind as their backup.
//
// The marker says one thing, to this device alone: whether what a copy must
// hold is what it was. It is taken over secrets (the drawn bytes of an owner
// identity, a founding salt), because a change of those is exactly what it
// has to see. So it is keyed (rule 5):
//
//  5. The marker is an HMAC under 32 random bytes this device draws for the
//     purpose and keeps beside its copies. The key is in no archive and is
//     never sent. Without it a marker tells nothing about what it was taken
//     over: not a secret, not how many owner identities or contacts there
//     are, and not whether two devices hold the same. Two markers from one
//     device tell only that something changed between them or did not. A
//     device that loses the key draws another, every marker it gave is then
//     not the marker now, and it makes one more copy.
//
//  6. A copy is signed by its identity, and no restore takes one that is
//     not (an_archive_is_signed_by_its_identity.go). The marker is taken
//     over that fact too, so every copy recorded before copies were signed
//     has a marker that is not the marker now, and so has a copy with no
//     marker recorded at all. Such a copy is behind whatever the device
//     holds, and is replaced at the first start of the software that signs,
//     without any archive being read to find that out. The same holds for
//     every copy recorded before each copy held every tier (EveryTier).
//
//  7. A copy a day old is replaced the same way (ACopyIsKeptFor). The marker
//     sees what comes back from nothing but a backup; what an Identity Agent
//     holds besides (its messages, its settings, what an add-on keeps) would
//     otherwise be as old as the last change of the marker, which on a machine
//     nobody sits at may be months. Such a copy is not behind, and status does
//     not say it is: status gives when it was made.
//
// The marker is given only where status is, to whoever may read status, and
// is never written to a log. A front end keeps it beside a copy it put
// somewhere else (a copy a person saved to another device, an owner's copy
// brought to a computer), to say later whether that copy is behind too.

// whatEachExportHolds lists, by archive name, the marker each archive the
// export route wrote was made under. Beside the route's list of names, and
// like it named with a leading dot, which no archive name may have. It is
// about copies on this device, so it is not carried in a backup.
const whatEachExportHolds = ".what-each-export-holds.json"

// theMarkersKey holds the 32 random bytes markers are keyed with (rule 5),
// beside the copies and, like the list above, named with a leading dot and
// not carried in a backup.
const theMarkersKey = ".what-a-copy-must-hold.key"

var theMarkersKeyMu sync.Mutex

// markersKey reads this device's key for markers from dir, drawing and
// keeping one when there is none or the one there is not 32 bytes.
func markersKey(dir string) ([]byte, error) {
	theMarkersKeyMu.Lock()
	defer theMarkersKeyMu.Unlock()
	path := filepath.Join(dir, theMarkersKey)
	if key, err := os.ReadFile(path); err == nil && len(key) == 32 {
		return key, nil
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// Written whole under another name first, so a key half written is never
	// read as the key.
	tmp := path + ".tmp"
	if err := writeAndSync(tmp, key); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return nil, err
	}
	return key, nil
}

// WhatACopyMustHold is the marker of what a copy of this Identity Agent must
// hold now, and whether there is anything a marker is taken over.
func (s *Service) WhatACopyMustHold() (marker string, anything bool, err error) {
	if s.Store == nil {
		return "", false, errors.New("this Identity Agent has no store to read")
	}
	held, anything, err := s.Store.WhatOnlyABackupBringsBack()
	if err != nil {
		return "", false, err
	}
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return "", false, err
	}
	sealedTo, err := json.Marshal([][]string{cfg.SealToPublicKeysB64, cfg.SealToOwnerBytesB64})
	if err != nil {
		return "", false, err
	}
	key, err := markersKey(filepath.Join(s.DataDir, "exports"))
	if err != nil {
		return "", false, err
	}
	files, anyFile, err := s.filesOnlyABackupBringsBack()
	if err != nil {
		return "", false, err
	}
	h := hmac.New(sha256.New, key)
	// The 3 is that a copy is signed by its identity (from 2) and holds every
	// tier (from 3): every copy recorded under a number before may be neither,
	// and so is behind (rule 6).
	h.Write([]byte("what a copy must hold, 3\n"))
	h.Write(held)
	h.Write(sealedTo)
	h.Write(files)
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil)),
		anything || anyFile || len(cfg.SealToPublicKeysB64) > 0, nil
}

// The files of the data directory that hold what only a backup brings back.
// Each holds something drawn at random on this device, or decided here, that
// is written nowhere else:
//
//   - shares_held: the private key of each recovery share this Identity
//     Agent agreed to hold for another identity. Restored without one, it is
//     no longer a holder, and the other identity's recovery has one holder
//     fewer without anybody being told;
//   - assets.json: the drawn bytes each asset's key is made from (an AI
//     agent, a utility app). Restored without them, nothing can sign as an
//     asset its identity's log already approved;
//   - messaging_keys, and didcomm_keys.json until those are sealed: the
//     messaging keys of this Identity Agent's identifiers, some drawn at
//     random. The key they are sealed under is not looked at: it can be held
//     another way with every keyset the same;
//   - login_forgotten_parties.json: which sign-in relationships were
//     forgotten, so that a party forgotten is not given the same identifier
//     again;
//   - asset_members.json and employees.json: who may sign in to an asset.
//     Restored from a copy made before somebody was removed, they may again.
//
// A file that is absent is told apart from one that is empty.
var filesOnlyABackupBringsBack = []string{"assets.json", "didcomm_keys.json", "login_forgotten_parties.json",
	"asset_members.json", "employees.json"}

const sharesHeldDir = "shares_held"

// filesOnlyABackupBringsBack is a digest of those files, and whether this
// Identity Agent holds a share or an asset. The messaging keys and the
// forgotten parties are in the digest and are not counted as "any": every
// Identity Agent has messaging keys, and one that holds nothing else is the
// one its words restore.
func (s *Service) filesOnlyABackupBringsBack() (digest []byte, any bool, err error) {
	h := sha256.New()
	field := func(v []byte) {
		var n [8]byte
		for i := 0; i < 8; i++ {
			n[7-i] = byte(uint64(len(v)) >> (8 * i))
		}
		h.Write(n[:])
		h.Write(v)
	}
	for _, name := range filesOnlyABackupBringsBack {
		raw, err := os.ReadFile(filepath.Join(s.DataDir, name))
		switch {
		case err == nil:
			h.Write([]byte{1})
			field([]byte(name))
			field(raw)
			any = any || (name == "assets.json" && len(raw) > 2)
		case os.IsNotExist(err):
			h.Write([]byte{0})
			field([]byte(name))
		default:
			return nil, false, err
		}
	}
	keysets, err := keysetfiles.SealedFiles(s.DataDir)
	if err != nil {
		return nil, false, err
	}
	for _, rel := range keysets {
		raw, err := os.ReadFile(filepath.Join(s.DataDir, rel))
		if os.IsNotExist(err) {
			continue // removed between the listing and the read
		}
		if err != nil {
			return nil, false, err
		}
		h.Write([]byte{3})
		field([]byte(filepath.ToSlash(rel)))
		field(raw)
	}
	entries, err := os.ReadDir(filepath.Join(s.DataDir, sharesHeldDir))
	if err != nil && !os.IsNotExist(err) {
		return nil, false, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		raw, err := os.ReadFile(filepath.Join(s.DataDir, sharesHeldDir, name))
		if os.IsNotExist(err) {
			continue // forgotten between the listing and the read
		}
		if err != nil {
			return nil, false, err
		}
		h.Write([]byte{2})
		field([]byte(name))
		field(raw)
		any = true
	}
	return h.Sum(nil), any, nil
}

// writeAndSync writes a file and has the operating system put it on the
// disk before it returns, so that a file renamed into place afterwards is
// not one a loss of power leaves empty.
func writeAndSync(path string, content []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(content); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// archiveBeingWritten ends the name an archive is written under until it is
// whole.
const archiveBeingWritten = ".being-written"

// ForgetWhatAnExportHolds drops what was recorded for name in dir. Done
// before an archive is written again under a name already used, so that a
// write that fails leaves no record saying the file there is something it may
// not be.
func ForgetWhatAnExportHolds(dir, name string) {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	holds := readWhatEachExportHolds(dir)
	if _, recorded := holds[name]; !recorded {
		return
	}
	delete(holds, name)
	if raw, err := json.Marshal(holds); err == nil {
		if err := os.WriteFile(filepath.Join(dir, whatEachExportHolds), raw, 0o600); err != nil {
			log.Printf("[backup] what a copy holds could not be forgotten before it is written again: %v", err)
		}
	}
}

// RememberWhatAnExportHolds records that the archive the export route wrote
// as name in dir was made under marker, and forgets every archive the route
// no longer keeps.
func RememberWhatAnExportHolds(dir, name, marker string) error {
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	holds := readWhatEachExportHolds(dir)
	holds[name] = marker
	for n := range holds {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			delete(holds, n)
		}
	}
	raw, err := json.Marshal(holds)
	if err != nil {
		return err
	}
	// Plain write on purpose, as the list of names is: not secret state.
	return os.WriteFile(filepath.Join(dir, whatEachExportHolds), raw, 0o600)
}

func readWhatEachExportHolds(dir string) map[string]string {
	holds := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(dir, whatEachExportHolds)); err == nil {
		// One that does not parse is started again: a copy with no marker is
		// read as behind, which makes a copy and never withholds one.
		if json.Unmarshal(raw, &holds) != nil || holds == nil {
			holds = map[string]string{}
		}
	}
	return holds
}

// whatTheNewestExportHolds is the marker the newest archive the export route
// wrote in dir, and that is still there, was made under: empty when none was
// recorded for it. found is false when there is no such archive.
func whatTheNewestExportHolds(dir string) (marker string, found bool) {
	name := newestExportName(dir)
	if name == "" {
		return "", false
	}
	exportLedgerMu.Lock()
	defer exportLedgerMu.Unlock()
	return readWhatEachExportHolds(dir)[name], true
}

// TheCopyOnThisDevice is how the newest copy on this device stands against
// what a copy must hold now.
type TheCopyOnThisDevice struct {
	// MustHold is the marker now.
	MustHold string
	// IsBehind is that there is a copy and it was made before what a copy
	// must hold last changed.
	IsBehind bool
	// IsOwed is that a copy should be made now without anybody asking: the
	// newest is behind or a day old, or there is none and there is something
	// only a copy brings back. Never true where this Identity Agent writes no
	// backup.
	IsOwed bool
}

// ACopyIsKeptFor is how long the newest copy on this device stands before
// another is made though nothing in the marker changed (rule 7).
const ACopyIsKeptFor = 24 * time.Hour

// theNewestCopyIsOld is that the newest copy in dir was made ACopyIsKeptFor
// ago or longer. One dated further ahead than that was written under a clock
// since put back, and is old too; one dated a little ahead is not, so a disk
// whose clock runs ahead of the machine's does not lead to a copy at every
// comparison.
func theNewestCopyIsOld(dir string, now time.Time) bool {
	at, err := time.Parse(time.RFC3339, NewestExportAt(dir))
	return err == nil && now.Sub(at).Abs() >= ACopyIsKeptFor
}

// HowTheCopyOnThisDeviceStands compares the newest copy the export route
// wrote on this device with what a copy must hold now.
func (s *Service) HowTheCopyOnThisDeviceStands() (TheCopyOnThisDevice, error) {
	// An Identity Agent that writes no backup at all has no copy to speak
	// of: it says nothing, and draws no key for a marker nobody reads.
	if s.writesNoBackupAtAll() {
		return TheCopyOnThisDevice{}, nil
	}
	marker, anything, err := s.WhatACopyMustHold()
	if err != nil {
		return TheCopyOnThisDevice{}, err
	}
	out := TheCopyOnThisDevice{MustHold: marker}
	dir := filepath.Join(s.DataDir, "exports")
	made, found := whatTheNewestExportHolds(dir)
	switch {
	case !found:
		out.IsOwed = anything
	case made == "":
		// Made before markers were recorded, so before copies were signed.
		out.IsBehind = true
	default:
		out.IsBehind = made != marker
	}
	out.IsOwed = out.IsOwed || out.IsBehind || theNewestCopyIsOld(dir, time.Now())
	if out.IsOwed && !s.writesACopyOnThisDevice() {
		out.IsOwed = false
	}
	return out, nil
}

// writesNoBackupAtAll is that nothing but this device could open what it
// wrote, or that it cannot sign what it wrote as its identity, so it writes
// none (status says not_backed_up and why).
func (s *Service) writesNoBackupAtAll() bool {
	if s.ownedWithNoSealKey() {
		return true
	}
	if !s.BeingFounded() && s.cannotSignAsTheIdentity() {
		return true
	}
	cfg, err := s.ConfigStore.LoadConfig()
	return err == nil && s.nothingElseCouldOpenWhatItWrites(cfg)
}

// writesACopyOnThisDevice is whether the export route would write a copy
// now: the Identity Agent is founded, and something other than this device
// could open what it wrote.
func (s *Service) writesACopyOnThisDevice() bool {
	if s.BeingFounded() || s.writesNoBackupAtAll() {
		return false
	}
	_, err := s.ConfigStore.LoadConfig()
	return err == nil
}

// ErrTheCopyCouldNotBeCompared is that how the copy stands could not be
// read. No copy was tried, so none failed.
var ErrTheCopyCouldNotBeCompared = errors.New("the copy on this device could not be compared with what a copy must hold")

// copyOnThisDevice makes one copy on this device at a time, whoever asks.
var copyOnThisDevice sync.Mutex

// WriteACopyOnThisDevice writes a complete archive as name in this Identity
// Agent's exports folder, keeps the newest ExportsKept of them, and records
// what the new one holds. It is the one way a copy is written there: for the
// export route, which a person or a front end asks, and for the Identity
// Agent itself when the copy it has is behind. The archive is ExportWithSeed's.
func (s *Service) WriteACopyOnThisDevice(mnemonic, seedB64, passphrase, name string, tiers []string) (*ExportResult, error) {
	if err := AcceptableExportName(name); err != nil {
		return nil, err
	}
	copyOnThisDevice.Lock()
	defer copyOnThisDevice.Unlock()
	return s.writeACopyOnThisDevice(mnemonic, seedB64, passphrase, name, tiers, APersonAsked)
}

func (s *Service) writeACopyOnThisDevice(mnemonic, seedB64, passphrase, name string, tiers []string, asked WhoAsked) (*ExportResult, error) {
	dir := filepath.Join(s.DataDir, "exports")
	// A copy that is there under this name in other capitals, where they do not
	// tell two files apart, is the one that is replaced: it keeps its one name.
	name = listedAs(dir, name)
	// An archive left half written by a device that stopped is no archive.
	if stale, err := filepath.Glob(filepath.Join(dir, "*"+archiveBeingWritten)); err == nil {
		for _, path := range stale {
			os.Remove(path)
		}
	}
	// Before the archive is made (rule 2). An Identity Agent that writes no
	// backup at all is refused by the export below, and draws no key first.
	var marker string
	var markerErr error
	if !s.writesNoBackupAtAll() {
		marker, _, markerErr = s.WhatACopyMustHold()
		ForgetWhatAnExportHolds(dir, name)
		// Listed before it is made, so one that is put in its place and not
		// recorded, by a device that stopped between the two, is still
		// counted.
		if err := ListAnExportToCome(dir, name); err != nil {
			log.Printf("[backup] the copy to be written could not be listed first: %v", err)
		}
	}
	result, err := s.exportAskedBy(mnemonic, seedB64, passphrase, filepath.Join(dir, name), tiers, ReasonAskedFor, asked)
	if err != nil {
		return nil, err
	}
	if lacks := result.messagingKeysLeftOut; lacks != nil && len(lacks) == 0 {
		s.letTheCopyThatHeldTheMessagingKeysGo(true)
	}
	// Only the newest few are kept, or asking on every opening fills the disk.
	if err := KeepTheNewestExports(dir, name); err != nil {
		log.Printf("[backup] could not remove older exported archives: %v", err)
	}
	if markerErr != nil {
		// The copy is kept with no marker, and so read as behind.
		log.Printf("[backup] what the copy holds could not be read, so it is not recorded: %v", markerErr)
		return result, nil
	}
	if marker == "" {
		return result, nil
	}
	if err := RememberWhatAnExportHolds(dir, name, marker); err != nil {
		log.Printf("[backup] what the copy holds could not be recorded: %v", err)
	}
	return result, nil
}

// WriteACopyIfTheOneHereIsBehind writes a copy on this device, as name, when
// one is owed: the newest is behind or a day old, or there is none and one is
// needed (TheCopyOnThisDevice.IsOwed). It says whether it wrote one.
// seed gives the root seed's base64 where the archive is opened with it, and
// is not called where the archive is sealed to owners. Whether one is owed is
// asked once nothing else is writing a copy, so a copy somebody asked for in
// the meantime is not made twice.
func (s *Service) WriteACopyIfTheOneHereIsBehind(name string, seed func() (string, error)) (bool, error) {
	if err := AcceptableExportName(name); err != nil {
		return false, err
	}
	copyOnThisDevice.Lock()
	defer copyOnThisDevice.Unlock()
	stands, err := s.HowTheCopyOnThisDeviceStands()
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrTheCopyCouldNotBeCompared, err)
	}
	if !stands.IsOwed {
		return false, nil
	}
	seedB64 := ""
	if cfg, cerr := s.ConfigStore.LoadConfig(); cerr != nil {
		return false, cerr
	} else if !s.sealsToAnOwner(cfg) {
		if seedB64, err = seed(); err != nil {
			return false, err
		}
	}
	if _, err := s.writeACopyOnThisDevice("", seedB64, "", name, nil, NobodyAsked); err != nil {
		return false, err
	}
	return true, nil
}
