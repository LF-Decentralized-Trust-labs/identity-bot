// Package keysetfiles keeps an Identity Agent's messaging keysets on disk: each
// in a file of its own, sealed under one key that this device's hardware holds.
//
//	messaging_keys/device.key       the key the keysets are sealed under, held as
//	                                every other secret of the profile is
//	                                (secureenclave.HoldKeyUnderTheGate): under the
//	                                hardware key, and under the log-out lock where
//	                                the profile has one
//	messaging_keys/<name>.keyset    one keyset, sealed with AES-256-GCM, and
//	                                unsealed beside it the fingerprint of its
//	                                public half
//	didcomm_keys.json               where every keyset was kept together, readable
//	                                by whoever read the file; now a note
//
// WHAT THIS HOLDS. A copy of the data directory opens no message and signs as
// nobody without this device's hardware key. Where a machine has no hardware
// key that works, the device key is held unwrapped, as every held key is there
// (KeyToHoldUnderTheWrapper), and then a copy of the directory still holds
// everything; it is put under the hardware at the first start that can.
//
// THE FINGERPRINT tells two keysets filed under one name apart where one of them
// does not open here, so that a backup says it lacks it. It is a digest of the
// four public keys, which are no secret, and nothing private goes into it. Whoever reads the folder learns nothing they
// could compute a key from. If they already know a set of public keys, they can
// tell that its private half is kept here and whether it is in force or replaced,
// and they see where two files hold the same keyset, also across two copies of the
// folder. The names of the files say as much to whoever knows an identifier. The seal is bound to it: a file whose
// fingerprint was exchanged does not open. Where the key is gone nobody can check
// that, and whoever can write there could remove the file as well. An earlier file
// of the same name, sealed under the same key and put back, opens: the seal shows
// which keyset a file holds, not that it is the latest.
//
// TAKING OVER THE FILE FROM BEFORE. While didcomm_keys.json holds keysets, it
// is the record. Every keyset in it is sealed into its own file, all of them
// are opened again from disk and compared, and only then does the note take the
// file's place, in one rename. Stopped anywhere before that, the file is still
// whole and it is done again; a keyset already sealed is left as it is. A
// restore writes the file again, from an archive, and it is taken over the same
// way.
//
// THE NOTE is not a JSON object, on purpose. An earlier version of this software
// reads it as a damaged key file, which it never replaces: it sends and opens no
// private messages, and makes no new keys that would cut this identity off from
// everybody who knows these. Run the later version again and they are all here.
package keysetfiles

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/messagingkeys"
	"identity-agent-core/secureenclave"
)

const (
	// TogetherFile is the file every keyset was kept in, and the form a backup
	// carries them in: a JSON object of keysets by the name each is filed under.
	TogetherFile = "didcomm_keys.json"
	// Dir is the folder of the sealed keysets, in the data directory.
	Dir = "messaging_keys"

	deviceKeyFile = "device.key"
	keysetSuffix  = ".keyset"
	// deviceKeyUse is what the device key is held for, bound into its envelope.
	deviceKeyUse = "messaging-keys"

	// A replaced keyset is filed under previousPrefix and the identifier. In
	// TogetherFile the time it was replaced has an entry of its own; here it is
	// in the keyset's file.
	previousPrefix      = "previous-messaging:"
	previousSincePrefix = "previous-messaging-since:"
	// A keyset handed over and not yet in force is filed under this and the
	// identifier.
	replacementPrefix = "replacement-messaging:"

	// aReplacedKeysetIsKept is as long as anybody still needs a replaced keyset
	// (ADR-061 section 8).
	aReplacedKeysetIsKept = 30 * 24 * time.Hour
)

// theNote is what stands in TogetherFile once its keysets are sealed.
const theNote = `"The messaging keys are in the messaging_keys folder, sealed by this device. ` +
	`This note stands where they were kept before, so that an earlier version of this software makes no new keys in their place."` + "\n"

// DeviceKeyFile is the file of the key the keysets are sealed under, in the
// data directory.
var DeviceKeyFile = filepath.Join(Dir, deviceKeyFile)

func init() {
	// Changing the identity secret re-seals the device key with the seed, and is
	// refused where that key does not open: left behind, it would never open again.
	secureenclave.RegisterGateSealedKeyFileThatMustMove(DeviceKeyFile, deviceKeyUse)
	// And the key of each folder set aside, which is still tried (bringBack).
	RegisterACopyOfTheDeviceKey(filepath.Join(SetAsidePrefix+"*", deviceKeyFile))
}

// RegisterACopyOfTheDeviceKey says where another package keeps a copy of
// DeviceKeyFile, relative to the data directory and possibly as a pattern, so
// that the copy is still under the profile's own keys when it is put back. A
// copy that does not open does not stop a change of the identity secret; one that
// cannot be read does, and one in a folder that cannot be listed is not found.
func RegisterACopyOfTheDeviceKey(rel string) {
	secureenclave.RegisterGateSealedKeyFile(rel, deviceKeyUse)
}

// PreviousName is the name aid's replaced keyset is filed under.
func PreviousName(aid string) string { return previousPrefix + aid }

// PreviousSinceName is the name TogetherFile gives the time it was replaced.
func PreviousSinceName(aid string) string { return previousSincePrefix + aid }

// Keyset is one keyset as it is kept.
type Keyset struct {
	Name string          `json:"name"`
	Keys json.RawMessage `json:"keys"`
	// Since is when a replaced keyset was replaced, zero for any other.
	Since time.Time `json:"since"`

	// fingerprint is what the file it was read from says beside it.
	fingerprint string
}

// fingerprintOf is the digest of keys' public half: of the seal a key log commits
// to that half with. Empty for what is no keyset.
func fingerprintOf(keys json.RawMessage) string {
	_, k, err := messagingkeys.Unmarshal(keys)
	if err != nil {
		return ""
	}
	anchor, err := k.Anchor()
	if err != nil {
		return ""
	}
	body, err := json.Marshal(anchor) // a map is written in the order of its names
	if err != nil {
		return ""
	}
	out, _ := iacrypto.Blake3QB64(append([]byte("identity-agent messaging keyset public half 1|"), body...))
	return out
}

// Opened remembers the device key while a profile is open, so that a message
// does not ask the hardware. The zero value remembers nothing yet. Its owner
// calls Forget when the profile is locked.
type Opened struct{ held, key []byte }

// Forget drops the device key.
func (o *Opened) Forget() {
	if o != nil {
		clear(o.key)
		o.held, o.key = nil, nil
	}
}

// Files is the messaging keysets of one data directory.
type Files struct {
	DataDir string
	// Opened, if set, remembers the device key between calls.
	Opened *Opened

	// aside is the folder of a set of keysets that was set aside, when these
	// are those.
	aside string
}

// mu orders everything that reads or writes these files in this process: the
// messaging, a backup, and a restore. Nothing is called back while it is held,
// so it may be taken under any other lock.
var mu sync.Mutex

// Hold keeps these files still while a restore writes them.
func Hold() (letGo func()) {
	mu.Lock()
	return mu.Unlock
}

// hold is Hold, and keeps the gate key from changing too: a device key opened,
// or sealed and written, in the middle of a change would be under neither.
func (f Files) hold() (letGo func()) {
	mu.Lock()
	change := secureenclave.KeepTheGateKey(f.DataDir)
	return func() {
		change()
		mu.Unlock()
	}
}

func (f Files) together() string { return filepath.Join(f.DataDir, TogetherFile) }
func (f Files) keyPath() string  { return filepath.Join(f.folder(), deviceKeyFile) }
func (f Files) folder() string {
	if f.aside != "" {
		return f.aside
	}
	return filepath.Join(f.DataDir, Dir)
}

// fileOf is the file name of the keyset filed under name. A digest, because a
// name may hold what a file system refuses.
func fileOf(name string) string {
	sum := sha256.Sum256([]byte(name))
	return hex.EncodeToString(sum[:]) + keysetSuffix
}

// IsTheNote reports whether raw is what stands in TogetherFile after its
// keysets were sealed: it holds no keyset.
func IsTheNote(raw []byte) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte(strings.TrimSpace(theNote)))
}

// IsTheNotesDigest is IsTheNote for a file of which only the digest is known, as
// an archive's header names it.
func IsTheNotesDigest(qb64 string) bool {
	note, err := iacrypto.Blake3QB64([]byte(theNote))
	return err == nil && qb64 == note
}

// SealedFiles is the sealed keysets' files, relative to dataDir and in order.
// The device key is not one of them.
func SealedFiles(dataDir string) ([]string, error) {
	return Files{DataDir: dataDir}.sealedFiles()
}

func (f Files) sealedFiles() ([]string, error) {
	entries, err := os.ReadDir(f.folder())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), keysetSuffix) {
			out = append(out, filepath.Join(filepath.Base(f.folder()), e.Name()))
		}
	}
	return out, nil
}

// unavailable is an error wrapping coretypes.ErrKeysUnavailable. It may travel
// to anybody, so it does not carry the cause, which can name a path: the log has
// that. A locked profile is still told apart.
func unavailable(what string, err error) error {
	if errors.Is(err, secureenclave.ErrIdentityLocked) {
		return fmt.Errorf("%w: %s: %w", coretypes.ErrKeysUnavailable, what, secureenclave.ErrIdentityLocked)
	}
	log.Printf("[messaging] ERROR: %s: %v", what, err)
	return fmt.Errorf("%w: %s", coretypes.ErrKeysUnavailable, what)
}

// readTogether is what TogetherFile holds. holds is false when there is no
// file, or only the note. A file that is there and cannot be read is an error,
// and nothing is written over it: read as empty, it would be replaced with new
// keys that nobody knows.
func (f Files) readTogether() (sets map[string]json.RawMessage, holds bool, err error) {
	raw, err := os.ReadFile(f.together())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err == nil {
		if IsTheNote(raw) {
			return nil, false, nil
		}
		if err = json.Unmarshal(raw, &sets); err == nil && sets == nil {
			err = errors.New("it holds no key set") // "null", which is never written here
		}
	}
	if err != nil {
		return nil, false, unavailable("the messaging key file cannot be read, and is left as it is. This Identity Agent "+
			"cannot send, receive or open private messages until it is restored from a backup", err)
	}
	return sets, true, nil
}

// ready has every keyset sealed in its own file. Where the file from before
// holds keysets and cannot be taken over now (a full disk, a locked profile),
// it answers them with the reason: they are still the record.
func (f Files) ready() (notYet map[string]json.RawMessage, why, err error) {
	sets, holds, err := f.readTogether()
	if err != nil {
		return nil, nil, err
	}
	if holds {
		if why := f.takeOver(sets); why != nil {
			if !errors.Is(why, secureenclave.ErrIdentityLocked) {
				log.Printf("[messaging] the messaging keys are not sealed yet, and are used as they were: %v", why)
			}
			return sets, why, nil
		}
		return nil, nil, nil
	}
	sealed, err := SealedFiles(f.DataDir)
	if err != nil {
		return nil, nil, unavailable("the folder of messaging keys cannot be read", err)
	}
	_, noteErr := os.Lstat(f.together())
	_, keyErr := os.Lstat(f.keyPath())
	if noteErr == nil && errors.Is(keyErr, fs.ErrNotExist) {
		return nil, nil, unavailable("the messaging keys cannot be opened",
			errors.New("their folder, or the key they are sealed under, is gone; restore them from a backup"))
	}
	if len(sealed) > 0 && errors.Is(noteErr, fs.ErrNotExist) {
		// The first keyset was sealed and the note was not left yet.
		if err := f.leaveTheNote(); err != nil {
			log.Printf("[messaging] the note for an earlier version could not be written: %v", err)
		}
	}
	return nil, nil, nil
}

func (f Files) leaveTheNote() error {
	return atomicfile.Write(f.together(), []byte(theNote), 0o600)
}

// takeOver seals every keyset of sets and puts the note in the file's place.
func (f Files) takeOver(sets map[string]json.RawMessage) error {
	key, err := f.deviceKey(true)
	if err != nil {
		if f.doesNotOpenHere(err) {
			// What was restored takes the place of what cannot be opened, and
			// that is set aside, not removed.
			if serr := f.setAsideWhatDoesNotOpen(); serr != nil {
				return errors.Join(err, serr)
			}
		}
		if key, err = f.deviceKey(true); err != nil {
			return err
		}
	}
	if f.Opened == nil {
		defer clear(key)
	}
	want, err := f.whatToSeal(key, sets)
	if err != nil {
		return err
	}
	for _, k := range want {
		if err := f.seal(key, k); err != nil {
			return err
		}
	}
	// Opened again as the next start will, before the only other copy goes.
	again, _, _, err := f.openDeviceKey()
	if err != nil {
		return fmt.Errorf("the key just kept does not open: %w", err)
	}
	defer clear(again)
	for _, k := range want {
		got, found, err := f.open(again, k.Name)
		if err != nil || !found || !same(got, k) {
			return fmt.Errorf("a keyset just sealed does not open to what it was (found %v): %w", found,
				errors.Join(err, errors.New("the file from before is kept")))
		}
	}
	if err := f.leaveTheNote(); err != nil {
		return err
	}
	log.Printf("[messaging] %d messaging keysets are now sealed by this device", len(want))
	return nil
}

// whatToSeal is what the file from before asks for, one keyset for each name.
//
// Where a different keyset is sealed under an identifier already (an archive
// was restored on the device it came from, or an earlier version was run in
// between), the file's is the one in force, as it always was. The one it takes
// the place of is kept as that identifier's previous keyset, so what was sent
// to it still opens.
func (f Files) whatToSeal(key []byte, sets map[string]json.RawMessage) ([]Keyset, error) {
	want := map[string]Keyset{}
	for name, keys := range sets {
		if strings.HasPrefix(name, previousSincePrefix) {
			continue
		}
		k := Keyset{Name: name, Keys: keys}
		if aid, ok := strings.CutPrefix(name, previousPrefix); ok {
			var since string
			_ = json.Unmarshal(sets[PreviousSinceName(aid)], &since)
			k.Since, _ = time.Parse(time.RFC3339, since) // none reads as long past, as it always did
		}
		want[name] = k
	}
	names := make([]string, 0, len(want))
	for name := range want {
		names = append(names, name)
	}
	sort.Strings(names)
	var displaced []Keyset
	for _, name := range names {
		have, found, err := f.open(key, name)
		if err != nil {
			continue // sealed here and not readable: the file's takes its place
		}
		if !found || same(have, want[name]) {
			continue
		}
		if !isAKeyset(want[name].Keys) && isAKeyset(have.Keys) {
			return nil, unavailable("the messaging key file holds something that is no keyset, and is left as it is",
				errors.New("the keyset sealed here for that name is not replaced with it"))
		}
		switch {
		case strings.HasPrefix(name, previousPrefix):
			if have.Since.After(want[name].Since) {
				want[name] = have
			}
		case !strings.Contains(name, ":"): // an identifier, not a keyset held aside
			displaced = append(displaced, Keyset{Name: PreviousName(name), Keys: have.Keys, Since: now().UTC().Truncate(time.Second)})
		}
	}
	// Those first, each under a name of its own: a stop between the two leaves
	// a keyset filed twice, never one filed nowhere.
	out := displaced
	for _, d := range displaced {
		delete(want, d.Name)
	}
	for _, name := range names {
		if k, ok := want[name]; ok {
			out = append(out, k)
		}
	}
	return out, nil
}

// now is the clock; tests set it.
var now = time.Now

// isAKeyset is whether raw could be one: an object, not a word or a number.
func isAKeyset(raw json.RawMessage) bool {
	var fields map[string]json.RawMessage
	return json.Unmarshal(raw, &fields) == nil && len(fields) > 0
}

func same(a, b Keyset) bool {
	return a.Name == b.Name && a.Since.Equal(b.Since) && bytes.Equal(compact(a.Keys), compact(b.Keys))
}

func compact(raw json.RawMessage) []byte {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return raw
	}
	return b.Bytes()
}

// errDeviceKeyGone is sealed keysets with no key beside them.
var errDeviceKeyGone = errors.New("the key the messaging keys are sealed under is gone; restore them from a backup")

// doesNotOpenHere reports whether err, from opening the device key, will be the
// answer next time too: the key is gone, its file is damaged, or this device's
// hardware works at this moment and still does not open it (the chip was
// cleared, or the folder came from another device). A file that cannot be read,
// a locked profile or hardware that is busy is none of these.
func (f Files) doesNotOpenHere(err error) bool {
	var reading *fs.PathError
	switch {
	case errors.Is(err, errDeviceKeyGone), errors.Is(err, secureenclave.ErrNotAHeldKey):
		return true
	case errors.Is(err, secureenclave.ErrIdentityLocked), errors.Is(err, secureenclave.ErrGateRequired), errors.As(err, &reading):
		return false
	}
	const use = "messaging-keys-test"
	probe := make([]byte, 32)
	if _, err := rand.Read(probe); err != nil {
		return false
	}
	held, err := secureenclave.HoldKeyUnderTheGate(f.DataDir, use, probe)
	if err != nil {
		return false
	}
	if kept, rerr := os.ReadFile(f.keyPath()); rerr != nil ||
		secureenclave.HeldKeyIsWrapped(kept) && !secureenclave.HeldKeyIsWrapped(held) {
		return false
	}
	back, _, _, err := secureenclave.OpenKeyHeldUnderTheGate(f.DataDir, use, held)
	if err != nil || !bytes.Equal(back, probe) {
		return false
	}
	key, _, _, err := f.openDeviceKey()
	clear(key)
	return err != nil && !errors.As(err, &reading)
}

// SetAsidePrefix begins the name of a folder of keysets this device could not
// open when others were restored. The rest of the name is when.
const (
	SetAsidePrefix = Dir + ".not-opened-"
	setAsideTime   = "20060102T150405.000000000"
)

// setAsideIsTried is for how long no new keys are made for an identifier whose
// keyset is in a folder set aside. That folder is tried at every start and every
// day (bringBack), so by then hardware that was only failing has opened it.
const setAsideIsTried = 7 * 24 * time.Hour

// eachAside gives do every folder set aside, and when it was.
func (f Files) eachAside(do func(aside Files, since time.Time)) error {
	entries, err := os.ReadDir(f.DataDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, e := range entries {
		if when, ok := strings.CutPrefix(e.Name(), SetAsidePrefix); ok {
			since, _ := time.Parse(setAsideTime, when)
			do(Files{DataDir: f.DataDir, aside: filepath.Join(f.DataDir, e.Name())}, since)
		}
	}
	return nil
}

// notHeld is the answer for a name with no keyset: nil, or an error where one
// may still come back from a folder set aside, so that no new one is made in its
// place. Only an identifier is ever given new keys.
func (f Files) notHeld(name string) error {
	if strings.Contains(name, ":") {
		return nil
	}
	waiting, err := f.stillTried()
	if err != nil {
		return unavailable("the messaging keys cannot be listed", err)
	}
	if waiting[fileOf(name)] != "" {
		return unavailable("this device could not open a messaging key and is still trying",
			errors.New("it is in a folder that was set aside"))
	}
	return nil
}

// stillTried is the keysets in folders set aside that may still open, by the
// name of their file, and where each is in the data directory.
func (f Files) stillTried() (map[string]string, error) {
	waiting := map[string]string{}
	var reading error // a folder that cannot be read may hold any of them
	err := f.eachAside(func(aside Files, since time.Time) {
		if now().Sub(since) > setAsideIsTried {
			return
		}
		held, err := os.ReadFile(aside.keyPath())
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			reading = err
			return
		}
		if !secureenclave.HeldKeyIsWrapped(held) {
			return
		}
		files, err := aside.sealedFiles()
		if err != nil {
			reading = err
		}
		for _, rel := range files {
			waiting[filepath.Base(rel)] = rel
		}
	})
	return waiting, errors.Join(err, reading)
}

// comeBack looks for the keyset filed under name in the folders set aside, where
// it is not here.
func (f Files) comeBack(name string) {
	if strings.Contains(name, ":") {
		return
	}
	if _, err := os.Lstat(filepath.Join(f.folder(), fileOf(name))); !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if waiting, _ := f.stillTried(); waiting[fileOf(name)] != "" {
		_ = f.bringBack()
	}
}

// bringBack takes in what is in a folder set aside once this device opens it.
// What is held now stays in force. A different keyset from the folder is kept as
// that identifier's previous one, unless a later one is.
func (f Files) bringBack() error {
	return f.eachAside(func(aside Files, since time.Time) {
		theirs, _, _, err := aside.openDeviceKey()
		if err != nil {
			return
		}
		defer clear(theirs)
		all := true
		err = aside.each(func(_ string, k Keyset) error {
			key, err := f.deviceKey(true)
			if err != nil {
				return err
			}
			if f.Opened == nil {
				defer clear(key)
			}
			have, found, err := f.open(key, k.Name)
			var reading *fs.PathError
			if errors.As(err, &reading) {
				all = false
				return nil
			}
			// One here that is damaged is not found: this one takes its place.
			if found && !same(have, k) && !strings.Contains(k.Name, ":") {
				k = Keyset{Name: PreviousName(k.Name), Keys: k.Keys, Since: since.Truncate(time.Second)}
				have, found, _ = f.open(key, k.Name)
			}
			if found && !(strings.HasPrefix(k.Name, previousPrefix) && k.Since.After(have.Since)) {
				if fingerprintOf(have.Keys) != fingerprintOf(k.Keys) && now().Sub(k.Since) <= aReplacedKeysetIsKept {
					all = false // still needed, and there is no place for it: it stays where it is, and is named
				}
				return nil
			}
			return f.seal(key, k)
		}, func(string, error) { all = false })
		if err != nil {
			log.Printf("[messaging] messaging keys that were set aside open again and could not be taken in yet: %v", err)
			return
		}
		log.Printf("[messaging] messaging keys that were set aside open again and were taken in")
		if all {
			if err := os.RemoveAll(aside.folder()); err != nil {
				log.Printf("[messaging] the folder they were in could not be removed: %v", err)
			}
		}
	})
}

func (f Files) setAsideWhatDoesNotOpen() error {
	to := filepath.Join(f.DataDir, SetAsidePrefix+now().UTC().Format(setAsideTime))
	if err := os.Rename(f.folder(), to); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f.Opened.Forget()
	log.Printf("[messaging] messaging keys this device cannot open were set aside in %s; the restored ones are used", to)
	return atomicfile.SyncDir(f.DataDir)
}

// openDeviceKey opens the key from disk. needsGate is true when the profile has
// a log-out lock and the key was held before it had.
func (f Files) openDeviceKey() (key, held []byte, needsGate bool, err error) {
	held, err = os.ReadFile(f.keyPath())
	if err != nil {
		return nil, nil, false, err
	}
	key, _, needsGate, err = secureenclave.OpenKeyHeldUnderTheGate(f.DataDir, deviceKeyUse, held)
	if err == nil && len(key) != 32 {
		err = errors.New("the key the messaging keys are sealed under has the wrong length")
	}
	if err != nil {
		return nil, nil, false, err
	}
	return key, held, needsGate, nil
}

// deviceKey is the key the keysets are sealed under: remembered, opened, or,
// with mayMake and where there are no sealed keysets, made. One is never made
// beside keysets it did not seal.
func (f Files) deviceKey(mayMake bool) ([]byte, error) {
	if f.Opened != nil && f.Opened.key != nil {
		if held, err := os.ReadFile(f.keyPath()); err == nil && bytes.Equal(held, f.Opened.held) {
			return f.Opened.key, nil
		}
		f.Opened.Forget()
	}
	key, held, _, err := f.openDeviceKey()
	if errors.Is(err, fs.ErrNotExist) && mayMake {
		if beforeListing != nil {
			beforeListing()
		}
		sealed, lerr := SealedFiles(f.DataDir)
		if lerr != nil {
			return nil, lerr
		}
		if len(sealed) == 0 {
			key, held, err = f.makeDeviceKey()
		} else if key, held, _, err = f.openDeviceKey(); errors.Is(err, fs.ErrNotExist) {
			// Read once more, because another process may have made the key and
			// sealed keysets under it in between.
			return nil, errDeviceKeyGone
		}
	}
	if err != nil {
		return nil, err
	}
	if f.Opened != nil {
		f.Opened.held, f.Opened.key = held, key
	}
	return key, nil
}

// beforeListing lets a test act between the two looks above.
var beforeListing func()

func (f Files) makeDeviceKey() (key, held []byte, err error) {
	key = make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, nil, err
	}
	if held, err = secureenclave.HoldKeyUnderTheGate(f.DataDir, deviceKeyUse, key); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(f.folder(), 0o700); err != nil {
		return nil, nil, err
	}
	// The folder's own name is on the disk before anything relies on it.
	if err := atomicfile.SyncDir(f.DataDir); err != nil {
		return nil, nil, err
	}
	if err := atomicfile.Create(f.keyPath(), held, 0o600); err != nil {
		if errors.Is(err, fs.ErrExist) { // another process made it first
			key, held, _, err = f.openDeviceKey()
		}
		return key, held, err
	}
	return key, held, nil
}

func sealer(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// sealedKeyset is a keyset's file. One of version 1 has no fingerprint; Tidy
// seals it again as version 2.
type sealedKeyset struct {
	V      int    `json:"v"`
	Public string `json:"public,omitempty"` // the fingerprint of the public half
	Sealed string `json:"sealed"`           // nonce and AES-256-GCM, base64
}

// boundTo is what a sealed keyset is bound to: its file, so that one put in
// another's place does not open as that one, and its fingerprint.
func (s sealedKeyset) boundTo(file string) []byte {
	if s.V == 1 {
		return []byte("identity-agent messaging keyset 1|" + file)
	}
	return []byte("identity-agent messaging keyset 2|" + s.Public + "|" + file)
}

func (f Files) seal(key []byte, k Keyset) error {
	out := sealedKeyset{V: 2, Public: fingerprintOf(k.Keys)}
	if have, found, err := f.open(key, k.Name); err == nil && found && same(have, k) && have.fingerprint == out.Public {
		return nil // as it is: a backup is not made again for it
	}
	plain, err := json.Marshal(k)
	if err != nil {
		return err
	}
	defer clear(plain)
	aead, err := sealer(key)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out.Sealed = base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, out.boundTo(fileOf(k.Name))))
	body, err := json.Marshal(out)
	if err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(f.folder(), fileOf(k.Name)), body, 0o600)
}

func (f Files) open(key []byte, name string) (k Keyset, found bool, err error) {
	raw, err := os.ReadFile(filepath.Join(f.folder(), fileOf(name)))
	if errors.Is(err, fs.ErrNotExist) {
		return Keyset{}, false, nil
	}
	if err != nil {
		return Keyset{}, false, err
	}
	k, err = openSealed(key, fileOf(name), raw)
	return k, err == nil, err
}

func openSealed(key []byte, file string, raw []byte) (k Keyset, err error) {
	var s sealedKeyset
	if err := json.Unmarshal(raw, &s); err != nil {
		return k, err
	}
	if s.V != 1 && s.V != 2 {
		return k, fmt.Errorf("a sealed keyset of version %d, which this version does not read", s.V)
	}
	box, err := base64.StdEncoding.DecodeString(s.Sealed)
	if err != nil {
		return k, err
	}
	aead, err := sealer(key)
	if err != nil {
		return k, err
	}
	if len(box) < aead.NonceSize() {
		return k, errors.New("cut short")
	}
	plain, err := aead.Open(nil, box[:aead.NonceSize()], box[aead.NonceSize():],
		s.boundTo(file))
	if err != nil {
		return k, err
	}
	defer clear(plain)
	if err := json.Unmarshal(plain, &k); err != nil {
		return k, err
	}
	if fileOf(k.Name) != file {
		return k, errors.New("it is another name's keyset")
	}
	if s.V != 1 {
		k.fingerprint = s.Public
	}
	return k, nil
}

// StillOpens reports whether the device key that is here opens what was read from
// sealed, files by their path in the data directory. known is false where that
// cannot be told now. The caller has Hold.
func (f Files) StillOpens(sealed map[string][]byte) (opens, known bool) {
	defer secureenclave.KeepTheGateKey(f.DataDir)()
	key, _, _, err := f.openDeviceKey()
	if err != nil {
		return false, errors.Is(err, fs.ErrNotExist) || f.doesNotOpenHere(err)
	}
	defer clear(key)
	for rel, raw := range sealed {
		if k, err := openSealed(key, filepath.Base(rel), raw); err == nil {
			clear(k.Keys)
			return true, true
		}
	}
	return len(sealed) == 0, true
}

// Has reports whether a keyset is filed under name. It opens nothing.
func (f Files) Has(name string) (bool, error) {
	defer f.hold()()
	notYet, _, err := f.ready()
	if err != nil {
		return false, err
	}
	if _, ok := notYet[name]; ok {
		return true, nil
	}
	f.comeBack(name)
	_, err = os.Lstat(filepath.Join(f.folder(), fileOf(name)))
	if errors.Is(err, fs.ErrNotExist) {
		return false, f.notHeld(name)
	}
	if err != nil {
		return false, unavailable("a messaging key cannot be read", err)
	}
	return true, nil
}

// Get is the keyset filed under name.
func (f Files) Get(name string) (k Keyset, found bool, err error) {
	defer f.hold()()
	notYet, why, err := f.ready()
	if err != nil {
		return Keyset{}, false, err
	}
	if errors.Is(why, secureenclave.ErrIdentityLocked) {
		return Keyset{}, false, unavailable("the messaging keys are not opened", why)
	}
	if keys, ok := notYet[name]; ok {
		k = Keyset{Name: name, Keys: keys}
		if aid, previous := strings.CutPrefix(name, previousPrefix); previous {
			var since string
			_ = json.Unmarshal(notYet[PreviousSinceName(aid)], &since)
			k.Since, _ = time.Parse(time.RFC3339, since)
		}
		return k, true, nil
	}
	f.comeBack(name)
	if _, err := os.Lstat(filepath.Join(f.folder(), fileOf(name))); errors.Is(err, fs.ErrNotExist) {
		return Keyset{}, false, f.notHeld(name)
	}
	key, err := f.deviceKey(false)
	if err != nil {
		return Keyset{}, false, unavailable("the messaging keys cannot be opened", err)
	}
	if f.Opened == nil {
		defer clear(key)
	}
	k, found, err = f.open(key, name)
	if err != nil {
		return Keyset{}, false, unavailable("a messaging key cannot be opened, and is left as it is; restore it from a backup", err)
	}
	return k, found, nil
}

// Put files k under its name, in place of whatever was there.
func (f Files) Put(k Keyset) error {
	defer f.hold()()
	_, why, err := f.ready()
	if err != nil {
		return err
	}
	if why != nil {
		// The file from before is still the record. A keyset filed beside it
		// would be taken for the older of the two.
		return unavailable("a messaging key cannot be kept until the others are sealed", why)
	}
	key, err := f.deviceKey(true)
	if err != nil {
		return unavailable("a messaging key cannot be sealed", err)
	}
	if f.Opened == nil {
		defer clear(key)
	}
	if err := f.seal(key, k); err != nil {
		return unavailable("a messaging key cannot be written", err)
	}
	if _, err := os.Lstat(f.together()); errors.Is(err, fs.ErrNotExist) {
		if err := f.leaveTheNote(); err != nil {
			return unavailable("a messaging key is sealed, and the note that says so could not be written", err)
		}
	}
	return nil
}

// Remove removes the keyset filed under name. None there is not an error.
func (f Files) Remove(name string) error {
	defer f.hold()()
	_, why, err := f.ready()
	if err != nil {
		return err
	}
	if why != nil {
		return unavailable("a messaging key cannot be removed until the others are sealed", why)
	}
	if err := f.remove(fileOf(name)); err != nil {
		return unavailable("a messaging key cannot be removed", err)
	}
	return nil
}

func (f Files) remove(file string) error {
	err := os.Remove(filepath.Join(f.folder(), file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return atomicfile.SyncDir(f.folder())
}

// each opens every sealed keyset. One that does not open is given to skipped.
func (f Files) each(do func(file string, k Keyset) error, skipped func(file string, err error)) error {
	files, err := f.sealedFiles()
	if err != nil || len(files) == 0 {
		return err
	}
	key, err := f.deviceKey(false)
	if err != nil {
		return err
	}
	if f.Opened == nil {
		defer clear(key)
	}
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(f.DataDir, rel))
		if err == nil {
			var k Keyset
			if k, err = openSealed(key, filepath.Base(rel), raw); err == nil {
				if err := do(filepath.Base(rel), k); err != nil {
					return err
				}
				continue
			}
		}
		skipped(rel, err)
	}
	return nil
}

// Tidy is run when a profile opens, and daily while it is open: it takes over
// the file from before, puts the device key under a protection it lacks, and
// removes each replaced keyset older than grace.
func (f Files) Tidy(grace time.Duration) error {
	defer f.hold()()
	_, why, err := f.ready()
	if err == nil {
		err = why
	}
	if err != nil {
		return err
	}
	if err := f.protectTheDeviceKey(); err != nil {
		log.Printf("[messaging] the key the messaging keys are sealed under is left as it was, not yet under this device's own: %v", err)
	}
	if err := f.bringBack(); err != nil {
		log.Printf("[messaging] whether messaging keys were set aside could not be read: %v", err)
	}
	return f.each(func(file string, k Keyset) error {
		if strings.HasPrefix(k.Name, previousPrefix) && now().Sub(k.Since) > grace {
			return f.remove(file)
		}
		if k.fingerprint == "" { // written as version 1
			key, err := f.deviceKey(false)
			if err == nil {
				err = f.seal(key, k)
			}
			if f.Opened == nil {
				clear(key)
			}
			if err != nil {
				log.Printf("[messaging] %s is left without its fingerprint, and it is tried again: %v", file, err)
			}
		}
		return nil
	}, func(file string, err error) {
		log.Printf("[messaging] ERROR: %s does not open and is left as it is; restore it from a backup: %v", file, err)
	})
}

// protectTheDeviceKey puts the device key under the hardware, and under the
// log-out lock, where it could not be when it was written.
func (f Files) protectTheDeviceKey() error {
	key, held, needsGate, err := f.openDeviceKey()
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(key)
	wrapped := secureenclave.HeldKeyIsWrapped(held)
	if !needsGate && (wrapped || !secureenclave.TheWrapperWorksHere(f.DataDir)) {
		return nil
	}
	better, err := secureenclave.HoldKeyUnderTheGate(f.DataDir, deviceKeyUse, key)
	if err != nil {
		return err
	}
	if wrapped && !secureenclave.HeldKeyIsWrapped(better) {
		return errors.New("the hardware key could not be used just now")
	}
	return atomicfile.Write(f.keyPath(), better, 0o600)
}

// Together is every keyset in the form of TogetherFile, for a backup, which is
// encrypted itself and must open on another device. It is nil where there is
// none. notCarried names files that do not open: where the key they are sealed
// under is gone or damaged that is all of them, and everything else is still
// backed up. Hardware that is only busy is an error, and the backup is made later.
//
// A file from before that is damaged is given as it is, as every other file is,
// and named.
func (f Files) Together() (raw []byte, notCarried []string, err error) {
	defer f.hold()()
	notYet, why, err := f.ready()
	if err != nil {
		if damaged, rerr := os.ReadFile(f.together()); rerr == nil && !IsTheNote(damaged) {
			return damaged, []string{TogetherFile}, nil
		}
		if _, kerr := os.Lstat(f.keyPath()); !errors.Is(kerr, fs.ErrNotExist) {
			return nil, nil, err
		}
		// The key is gone. What it sealed is named below, or the folder where
		// that is gone too.
		if all, lerr := f.sealedFiles(); lerr != nil || len(all) == 0 {
			return nil, []string{Dir}, lerr
		}
		err = nil
	}
	if errors.Is(why, secureenclave.ErrIdentityLocked) {
		return nil, nil, why
	}
	if waiting, _ := f.stillTried(); len(waiting) > 0 {
		_ = f.bringBack()
	}
	here, err := f.sealedFiles()
	if at, serr := os.Stat(f.folder()); err != nil && (serr != nil || at.IsDir()) {
		return nil, nil, fmt.Errorf("the folder of messaging keys cannot be read: %w", err)
	}
	sets := map[string]json.RawMessage{}
	carried := map[string]bool{} // by fingerprint
	err = f.each(func(_ string, k Keyset) error {
		sets[k.Name] = k.Keys
		if k.fingerprint == "" {
			k.fingerprint = fingerprintOf(k.Keys)
		}
		carried[k.fingerprint] = true
		if aid, ok := strings.CutPrefix(k.Name, previousPrefix); ok {
			sets[PreviousSinceName(aid)], _ = json.Marshal(k.Since.UTC().Format(time.RFC3339))
		}
		return nil
	}, func(file string, err error) {
		log.Printf("[messaging] ERROR: %s does not open, and no backup carries it: %v", file, err)
		notCarried = append(notCarried, file)
	})
	if err != nil && len(here) > 0 {
		if !errors.Is(err, fs.ErrNotExist) && !f.doesNotOpenHere(err) {
			return nil, nil, fmt.Errorf("the messaging keys cannot be opened: %w", err)
		}
		log.Printf("[messaging] ERROR: the messaging keys do not open on this device, and no backup carries them: %v", err)
		notCarried = here
	}
	// A replaced keyset that does not open is needed no longer than one that does.
	// When it was replaced is sealed; its file was written then or later.
	for name := range sets {
		old := filepath.Join(Dir, fileOf(PreviousName(name)))
		if at, serr := os.Stat(filepath.Join(f.DataDir, old)); serr == nil && now().Sub(at.ModTime()) > aReplacedKeysetIsKept {
			notCarried = slices.DeleteFunc(notCarried, func(rel string) bool { return rel == old })
		}
	}
	for name, keys := range notYet {
		sets[name] = keys
		carried[fingerprintOf(keys)] = true
	}
	delete(carried, "") // says of no two that they are the same
	// And what is only in a folder set aside, whether or not it may still open. It
	// is told by its fingerprint, not its name: an older archive may have put
	// another keyset under the same one. What takes the place of a keyset held
	// here is needed as long as a replaced one is.
	past := map[string]bool{}
	for name := range sets {
		past[fileOf(name)], past[fileOf(PreviousName(name))], past[fileOf(replacementPrefix+name)] = true, true, true
	}
	if err := f.eachAside(func(aside Files, since time.Time) {
		files, err := aside.sealedFiles()
		if err != nil {
			notCarried = append(notCarried, filepath.Base(aside.folder()))
		}
		for _, rel := range files {
			var s sealedKeyset
			raw, _ := os.ReadFile(filepath.Join(f.DataDir, rel))
			_ = json.Unmarshal(raw, &s)
			if s.V != 1 && carried[s.Public] || past[filepath.Base(rel)] && now().Sub(since) > aReplacedKeysetIsKept {
				continue
			}
			notCarried = append(notCarried, rel)
		}
	}); err != nil {
		return nil, nil, fmt.Errorf("the messaging keys cannot be listed: %w", err)
	}
	sort.Strings(notCarried)
	if len(sets) == 0 {
		return nil, notCarried, nil
	}
	raw, err = json.MarshalIndent(sets, "", "  ")
	return raw, notCarried, err
}
