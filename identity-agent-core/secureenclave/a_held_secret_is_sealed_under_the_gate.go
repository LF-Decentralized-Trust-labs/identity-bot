package secureenclave

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"identity-agent-core/atomicfile"
)

// THE OTHER SECRETS A LOGGED-OUT IDENTITY KEEPS (ADR-074 section 2).
//
// The root seed is sealed under the gate key GK. The recovery phrase reproduces
// that seed and the backup credential key opens a person's cloud sign-in, so
// they get the same layer: under the hardware wrapper alone, anything that can
// ask the device to unwrap (any process of the same user, on the same machine)
// reads them while the identity is locked. With the gate layer there is no key
// to open them with until the owner passes the provider.
//
// Same rule as the seed: a gated profile that is locked writes and reads none
// of them; a profile with no gate is served exactly as before.

// keyUnderGateSuffix names a held key that carries the gate layer, so an
// envelope written without it does not open as one written with it.
const keyUnderGateSuffix = "+gate"

// HoldKeyUnderTheGate is KeyToHoldUnderTheWrapper with the gate layer: for a
// gated profile the key is sealed under GK first, and a locked profile gets
// ErrIdentityLocked and nothing is written.
func HoldKeyUnderTheGate(dataDir, what string, key []byte) ([]byte, error) {
	sealer, gated, err := theGateForThisSeedToStore(dataDir)
	if err != nil {
		return nil, err
	}
	if !gated {
		return KeyToHoldUnderTheWrapper(dataDir, what, key)
	}
	sealed, err := sealer.Seal(key)
	if err != nil {
		return nil, fmt.Errorf("seal the %s key under the gate key: %w", what, err)
	}
	// Under the profile's own hardware key, as its seed is; and, where that
	// cannot be used, under the key the profile was opened under.
	var second *string
	if name, known := openedUnderOf(dataDir); known {
		second = &name
	}
	return KeyToHoldUnderTheProfilesKey(dataDir, profileOf(dataDir), second, what+keyUnderGateSuffix, sealed, false)
}

// OpenKeyHeldUnderTheGate reverses HoldKeyUnderTheGate. A locked, gated profile
// gets ErrIdentityLocked whatever is on disk. needsGate is true when the profile
// is gated and the key was held before it had the gate layer: it is served, and
// the caller holds it again with HoldKeyUnderTheGate.
func OpenKeyHeldUnderTheGate(dataDir, what string, held []byte) (key []byte, wrapped, needsGate bool, err error) {
	sealer, gated, err := theGateForThisSeed(dataDir)
	if err != nil {
		return nil, false, false, err
	}
	if !gated {
		key, wrapped, err = OpenKeyHeldUnderTheWrapper(what, held)
		return key, wrapped, false, err
	}
	if sealed, w, gerr := OpenKeyHeldUnderTheWrapper(what+keyUnderGateSuffix, held); gerr == nil {
		plain, oerr := sealer.Open(sealed)
		if oerr != nil {
			return nil, w, false, fmt.Errorf("the %s key does not open under the gate key: %w", what, oerr)
		}
		return plain, w, false, nil
	}
	key, wrapped, err = OpenKeyHeldUnderTheWrapper(what, held)
	return key, wrapped, err == nil, err
}

// gateKeyStill has a *sync.Mutex for each data directory.
var gateKeyStill sync.Map

// KeepTheGateKey keeps the gate key of the profile at dataDir from changing
// until letGo is called. What seals a key under the gate and writes it holds
// this across both, and a change of the gate key holds it from its first write
// until the new key is the one in memory. Otherwise a key sealed in the middle
// of a change is left under the gate key that is gone, and nothing opens it.
//
// It is not re-entrant. Take a lock of your own first, then this one.
func KeepTheGateKey(dataDir string) (letGo func()) {
	mu, _ := gateKeyStill.LoadOrStore(filepath.Clean(dataDir), new(sync.Mutex))
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

var (
	gateKeyFilesMu sync.Mutex
	gateKeyFiles   = map[string]gateKeyFile{} // by path relative to the data directory
)

// gateKeyFile is what a registered file's key is held for, and whether a change
// of the gate key is refused where the file does not open.
type gateKeyFile struct {
	what     string
	mustMove bool
	// copied is that a pattern found it: a copy kept beside the key in use.
	copied bool
	// seed is that the file is a copy of the root seed's own file, which is
	// written and opened in another way than a held key.
	seed bool
}

// RegisterGateSealedKeyFile tells this package that the file at rel (relative to
// a profile's data directory) holds a key made by HoldKeyUnderTheGate for what,
// so that changing the gate key (the identity secret) re-seals it with the seed.
// A package that holds such a key calls this once, at init.
//
// rel may be a pattern (path.Match, with the slashes of either platform): a
// package that keeps copies of its key beside the one in use registers them too.
func RegisterGateSealedKeyFile(rel, what string) {
	registerGateKeyFile(rel, gateKeyFile{what: what})
}

// RegisterGateSealedKeyFileThatMustMove is RegisterGateSealedKeyFile for a key
// whose loss cannot be made good. A change of the gate key is refused, before it
// begins, where the hardware does not open the file: that may pass, and a file
// left under the key that goes would never open again.
func RegisterGateSealedKeyFileThatMustMove(rel, what string) {
	registerGateKeyFile(rel, gateKeyFile{what: what, mustMove: true})
}

func registerGateKeyFile(rel string, file gateKeyFile) {
	gateKeyFilesMu.Lock()
	defer gateKeyFilesMu.Unlock()
	gateKeyFiles[filepath.ToSlash(rel)] = file
}

// gateKeyFilesAt is the registered key files there may be at dataDir, by their
// path relative to it. A pattern stands for the files it finds.
func gateKeyFilesAt(dataDir string) map[string]gateKeyFile {
	gateKeyFilesMu.Lock()
	defer gateKeyFilesMu.Unlock()
	files := map[string]gateKeyFile{}
	for rel, file := range gateKeyFiles {
		if !strings.ContainsAny(rel, "*?[") {
			files[filepath.FromSlash(rel)] = file
			continue
		}
		file.copied = true
		for _, rel := range whatAPatternFinds(dataDir, "", strings.Split(rel, "/")) {
			files[rel] = file
		}
	}
	return files
}

// whatAPatternFinds is what the segments match under at in dataDir. A folder that cannot
// be read is one of them itself, since what is in it is not known: reading it fails as
// reading a copy does.
func whatAPatternFinds(dataDir, at string, segments []string) (found []string) {
	if len(segments) == 0 {
		return []string{at}
	}
	// A file where a folder is to be holds nothing.
	leads := func(kind fs.FileMode) bool { return len(segments) == 1 || kind.IsDir() || kind&fs.ModeSymlink != 0 }
	if !strings.ContainsAny(segments[0], "*?[") {
		next := filepath.Join(at, segments[0])
		if is, err := os.Lstat(filepath.Join(dataDir, next)); errors.Is(err, fs.ErrNotExist) || err == nil && !leads(is.Mode()) {
			return nil
		}
		return whatAPatternFinds(dataDir, next, segments[1:])
	}
	entries, err := os.ReadDir(filepath.Join(dataDir, at))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return []string{at}
	}
	for _, e := range entries {
		if is, _ := path.Match(segments[0], e.Name()); is && leads(e.Type()) {
			found = append(found, whatAPatternFinds(dataDir, filepath.Join(at, e.Name()), segments[1:])...)
		}
	}
	return found
}

// ReSealGateHeldSecrets moves everything held under the gate key besides the
// root seed in use (the kept copies of a root seed, the recovery phrases and the
// registered key files) from one key to another. open must accept what either key
// sealed, so that doing it twice, as a crash and a retry do, is the same as once.
// Nothing held is not an error.
//
// A key file that is damaged, or that neither key opens, is left as it is and
// logged: there is nothing in it to move, and it must not keep the seed, which
// moves with it, from being opened.
func ReSealGateHeldSecrets(dataDir string, open, seal func([]byte) ([]byte, error)) error {
	return reSealGateHeldSecrets(dataDir, open, seal, false, func(path string, b []byte) error {
		return atomicfile.Write(path, b, 0o600)
	})
}

// ErrAKeyThatMustMoveDoesNotOpen is GateHeldSecretsCanMove's answer where the
// hardware does not open a key registered with RegisterGateSealedKeyFileThatMustMove.
// Any other error of its is about something else that is held.
var ErrAKeyThatMustMoveDoesNotOpen = errors.New("a key that would be lost does not open on this device now")

// GateHeldSecretsCanMove does all that ReSealGateHeldSecrets does except write.
// It is asked before a change of the gate key begins, because one that has begun
// must be finished before the identity opens again. For the same reason only this
// refuses a file that must move and does not open.
func GateHeldSecretsCanMove(dataDir string, open, seal func([]byte) ([]byte, error)) error {
	return reSealGateHeldSecrets(dataDir, open, seal, true, func(string, []byte) error { return nil })
}

func reSealGateHeldSecrets(dataDir string, open, seal func([]byte) ([]byte, error), asked bool, write func(string, []byte) error) error {
	for _, slot := range []phraseSlot{slotInForce, slotMovingTo} {
		if err := reSealPhrase(slot, dataDir, open, seal, write); err != nil {
			return err
		}
	}
	for rel, file := range gateKeyFilesAt(dataDir) {
		if file.seed {
			if err := reSealAKeptSeed(filepath.Join(dataDir, rel), dataDir, open, seal, write); err != nil {
				return err
			}
			continue
		}
		if err := reSealKeyFile(filepath.Join(dataDir, rel), file.what, dataDir, open, seal, asked && file.mustMove, write); err != nil {
			return err
		}
	}
	return nil
}

// reSealKeyFile moves one key file. refuse is that hardware which does not open it
// is an error however long it goes on.
func reSealKeyFile(path, what, dataDir string, open, seal func([]byte) ([]byte, error), refuse bool, write func(string, []byte) error) error {
	held, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var plain []byte
	if sealed, _, gerr := OpenKeyHeldUnderTheWrapper(what+keyUnderGateSuffix, held); gerr == nil {
		if plain, err = open(sealed); err != nil {
			log.Printf("[secureenclave] ERROR: the %s key does not open under this identity's gate key, and is left as it is: %v", what, err)
			return nil
		}
	} else if plain, _, err = OpenKeyHeldUnderTheWrapper(what, held); errors.Is(err, ErrNotAHeldKey) {
		log.Printf("[secureenclave] the %s key is not held under the gate, and is left as it is", what)
		return nil
	} else if err != nil {
		if errors.Is(err, ErrHeldForSomethingElse) {
			err = gerr
		}
		if refuse && !errors.Is(err, ErrNotAHeldKey) {
			return fmt.Errorf("%w: the %s key: %w", ErrAKeyThatMustMoveDoesNotOpen, what, err)
		}
		name, wrapped := HeldKeysWrapKey(held)
		if wrapped && theHardwareRefuses(dataDir, name, func() bool {
			for _, use := range []string{what + keyUnderGateSuffix, what} {
				if _, _, err := OpenKeyHeldUnderTheWrapper(use, held); err == nil {
					return true
				}
			}
			return false
		}) {
			log.Printf("[secureenclave] ERROR: this device's hardware works and does not open the %s key, which is left as it is: %v", what, err)
			return nil
		}
		return fmt.Errorf("the %s key cannot be opened to re-seal it: %w", what, err)
	}
	sealed, err := seal(plain)
	if err != nil {
		return err
	}
	// Under the profile's own hardware key, or the one this file was under.
	var second *string
	if name, wrapped := HeldKeysWrapKey(held); wrapped {
		second = &name
	}
	out, err := KeyToHoldUnderTheProfilesKey(dataDir, profileOf(dataDir), second, what+keyUnderGateSuffix, sealed, false)
	if err != nil {
		return err
	}
	return write(path, out)
}

// theHardwareIsAskedAgainAfter is the time between two tries of a held key the
// hardware did not open.
const theHardwareIsAskedAgainAfter = 700 * time.Millisecond

// theHardwareRefuses reports whether this device's hardware works now, shown by
// wrapping and opening a test value, and still does not open what opens asks for
// however often it is asked, some time apart: it was wrapped by a chip that was
// cleared, or by another device. The test value goes under the hardware key name,
// the one that is recorded with what does not open.
func theHardwareRefuses(dataDir, name string, opens func() bool) bool {
	probe := make([]byte, 32)
	if _, err := rand.Read(probe); err != nil {
		return false
	}
	base := platformSeedWrapper()
	if base == nil {
		return false
	}
	same, err := wrapperThatOpens(base, name)
	if err != nil || !wrapperWorksAt(same, dataDir) {
		return false
	}
	for try := range 4 {
		if try > 0 {
			time.Sleep(theHardwareIsAskedAgainAfter)
		}
		test, err := same.Wrap(probe)
		if err != nil {
			return false
		}
		if back, err := same.Unwrap(test); err != nil || !bytes.Equal(back, probe) {
			return false
		}
		if opens() {
			return false
		}
	}
	return true
}

func reSealPhrase(slot phraseSlot, dataDir string, open, seal func([]byte) ([]byte, error), write func(string, []byte) error) error {
	phraseMu.Lock()
	defer phraseMu.Unlock()
	raw, err := os.ReadFile(slot.path(dataDir))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var env phraseEnvelope
	if json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "" {
		return fmt.Errorf("recovery phrase envelope corrupt")
	}
	dk, err := phraseDataKey(env)
	if err != nil {
		return err
	}
	sealedB, err := base64.StdEncoding.DecodeString(env.Sealed)
	if err != nil {
		return fmt.Errorf("recovery phrase envelope corrupt: %w", err)
	}
	inner, err := openPhrase(slot.holder, dk, sealedB)
	if err != nil {
		return err
	}
	if env.Gate != "" {
		if inner, err = open(inner); err != nil {
			return fmt.Errorf("the recovery phrase does not open under the gate key: %w", err)
		}
	}
	gated, err := seal(inner)
	if err != nil {
		return err
	}
	re, err := sealPhrase(slot.holder, dk, gated)
	if err != nil {
		return err
	}
	env.Sealed, env.Gate = base64.StdEncoding.EncodeToString(re), gateScheme
	out, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if bytes.Equal(out, raw) {
		return nil
	}
	return write(slot.path(dataDir), out)
}

// AHeldSecretLacksTheGateLayer reports whether any secret this package knows
// holds (a recovery phrase, a registered key file, a kept copy of the root seed)
// exists at dataDir without the gate layer, so that code running as the same user
// could read it while the identity is locked. It reads only what the files say
// about themselves and asks the platform nothing, so a screen can poll it. A file
// that cannot be read as an envelope counts as lacking the layer, but for a copy.
func AHeldSecretLacksTheGateLayer(dataDir string) bool {
	for _, slot := range []phraseSlot{slotInForce, slotMovingTo} {
		raw, err := os.ReadFile(slot.path(dataDir))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		var env phraseEnvelope
		if err != nil || json.Unmarshal(raw, &env) != nil || env.Gate == "" {
			return true
		}
	}
	for rel, file := range gateKeyFilesAt(dataDir) {
		raw, err := os.ReadFile(filepath.Join(dataDir, rel))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if file.seed {
			var env seedEnvelope
			if err != nil || json.Unmarshal(raw, &env) == nil && env.V >= 1 && env.Wrap != "" && env.Gate == "" {
				return true
			}
			continue // under the gate, or damaged: no seed is in it
		}
		var env heldKeyEnvelope
		bad := err == nil && (json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "")
		if bad && file.copied {
			continue // a damaged copy, set aside because it is: no key is in it
		}
		if err != nil || bad || env.Holder != holderHeldKey+":"+file.what+keyUnderGateSuffix {
			return true
		}
	}
	return false
}
