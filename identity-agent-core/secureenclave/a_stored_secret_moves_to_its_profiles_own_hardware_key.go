package secureenclave

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"identity-agent-core/atomicfile"
)

// WHAT A PROFILE HOLDS MOVES TO THE PROFILE'S OWN HARDWARE KEY (ADR-074 section 3).
//
// A profile's stored secrets are each wrapped by a hardware key, and each
// envelope records the name of the key it was wrapped under. The key a profile
// should be under is its own (ProfileKeyName). An envelope that records another
// name (the device-wide key, or a name of the earlier spelling that the profiles
// of one device shared) is moved: unwrapped under the key it records and
// wrapped under the profile's own.
//
// THE RULES THIS FILE KEEPS.
//
//  1. Only the hardware wrap changes. What was wrapped is put back byte for
//     byte, so a secret that is also sealed under the profile's gate key stays
//     sealed under it, and the move needs no gate key, no person and no open
//     profile: a logged-out profile moves, and stays locked.
//  2. The seed's envelope is edited, never written through the seed's writers:
//     those take a seed and keep at most 64 bytes of it, and what is moved here
//     is a seed still sealed under the gate key, which is longer.
//  3. Nothing is written until the profile's own key has been made and has
//     wrapped and opened a test value. If it cannot, every envelope is left as
//     it is and the next start tries again.
//  4. Each envelope moves whole or not at all. The new one is built in memory,
//     read back there by the reader that will read it from disk, and compared
//     with what was unwrapped; only then does it replace the file, atomically.
//     So at every instant every file opens under the name it records, a stop at
//     any point leaves a profile that opens, and doing the move twice is the
//     same as doing it once.
//  5. It never moves to the device-wide key (a platform with no key to name is
//     left alone), never deletes a hardware key, and never touches an envelope
//     that is not wrapped.

// afterAWrapMoved lets a test stop the move where a crash would. Nil outside
// tests.
var afterAWrapMoved func(path string) error

// UseAStopInTheMove installs a function that is called after each envelope has
// moved; an error from it stops the move there, as a crash would. It returns the
// function that removes it. For tests.
func UseAStopInTheMove(f func(path string) error) (restore func()) {
	prev := afterAWrapMoved
	afterAWrapMoved = f
	return func() { afterAWrapMoved = prev }
}

// aStoredWrap is one envelope on disk whose hardware wrap can be moved.
type aStoredWrap struct {
	path, what string
	// recorded is the name of the key the envelope says it is under, scheme the
	// wrap it says it has, blob the wrapped bytes.
	recorded, scheme string
	blob             []byte
	// rebuilt is the file with the wrap replaced and nothing else changed.
	rebuilt func(scheme string, blob []byte, name, protection, why string) ([]byte, error)
	// readBack opens the hardware wrap of a rebuilt file the way the reader of
	// this kind of file does, and says which key name the file records.
	readBack func(file []byte) (unwrapped []byte, name string, err error)
	// put replaces the file on disk. Nil is a plain atomic replace; the seed
	// has its own, so that every writer of the seed's file is one that is named.
	put func(file []byte) error
}

// MoveWhatIsStoredToTheProfilesOwnKey moves the hardware wrap of everything the
// profile at dataDir holds that is not under the profile's own hardware key: its
// root seed, the data key of each recovery phrase, each key file registered with
// RegisterGateSealedKeyFile, and the held-key files the caller names (the gate
// keeps its own). It returns how many envelopes it moved. An error means some
// were left where they were, each still opening under the name it records.
//
// Call it before the core serves, with nothing else writing to the profile.
func MoveWhatIsStoredToTheProfilesOwnKey(dataDir, profile string, heldKeyFiles []string) (moved int, err error) {
	phraseMu.Lock()
	defer phraseMu.Unlock()
	wraps := []aStoredWrap{}
	if w, ok := theSeedsStoredWrap(dataDir); ok {
		wraps = append(wraps, w)
	}
	for _, slot := range []phraseSlot{slotInForce, slotMovingTo} {
		if w, ok := aPhrasesStoredWrap(slot, dataDir); ok {
			wraps = append(wraps, w)
		}
	}
	gateKeyFilesMu.Lock()
	for rel := range gateKeyFiles {
		heldKeyFiles = append(heldKeyFiles, filepath.Join(dataDir, rel))
	}
	gateKeyFilesMu.Unlock()
	for _, path := range heldKeyFiles {
		if w, ok := aHeldKeysStoredWrap(path); ok {
			wraps = append(wraps, w)
		}
	}
	return moveTheseWraps(dataDir, profile, wraps)
}

// MoveAHeldKeyToTheProfilesOwnKey is the same move for one held-key file.
func MoveAHeldKeyToTheProfilesOwnKey(dataDir, profile, path string) (moved bool, err error) {
	w, ok := aHeldKeysStoredWrap(path)
	if !ok {
		return false, nil
	}
	n, err := moveTheseWraps(dataDir, profile, []aStoredWrap{w})
	return n == 1, err
}

func moveTheseWraps(dataDir, profile string, wraps []aStoredWrap) (moved int, err error) {
	base := platformSeedWrapper()
	if base == nil || profile == "" {
		return 0, nil
	}
	own := theProfilesOwnKey(base, dataDir, profile)
	if own.name == "" {
		return 0, nil // no key of the profile's own to move to
	}
	toMove := wraps[:0:0]
	for _, w := range wraps {
		if w.recorded != own.name {
			toMove = append(toMove, w)
		}
	}
	if len(toMove) == 0 {
		return 0, nil
	}
	// The profile's own key is made, and shown to wrap and open, before the
	// first write. This is a wrap, and it leaves at most a key nothing uses.
	if !wrapperWorksAt(own.w, dataDir) {
		return 0, fmt.Errorf("this profile's own hardware key cannot be used, so nothing was moved to it")
	}
	probe := make([]byte, 32)
	if _, rerr := rand.Read(probe); rerr != nil {
		return 0, rerr
	}
	if _, _, _, perr := wrapAndCheck(own.w, "test value", probe); perr != nil {
		return 0, fmt.Errorf("this profile's own hardware key did not wrap and open a test value, so nothing was moved to it: %w", perr)
	}
	var failed []error
	for _, w := range toMove {
		if merr := moveOneWrap(base, own, w); merr != nil {
			failed = append(failed, fmt.Errorf("%s: %w", w.what, merr))
			continue
		}
		moved++
		if afterAWrapMoved != nil {
			if herr := afterAWrapMoved(w.path); herr != nil {
				return moved, herr
			}
		}
	}
	return moved, errors.Join(failed...)
}

func moveOneWrap(base SeedWrapper, own aKeyToWrapUnder, w aStoredWrap) error {
	if !wrapperOpensScheme(base, w.scheme) {
		return fmt.Errorf("it is wrapped with %q, which this build cannot open", w.scheme)
	}
	from, err := wrapperThatOpens(base, w.recorded)
	if err != nil {
		return err
	}
	plain, err := from.Unwrap(w.blob)
	if err != nil {
		return fmt.Errorf("it does not open under the key it records: %w", err)
	}
	defer clear(plain)
	blob, protection, why, err := wrapAndCheck(own.w, w.what, plain)
	if err != nil {
		return err
	}
	file, err := w.rebuilt(own.w.Scheme(), blob, own.name, protection, why)
	if err != nil {
		return err
	}
	// Read back as the reader will read it, before it is the copy on disk.
	back, name, err := w.readBack(file)
	if err != nil {
		return fmt.Errorf("the moved envelope does not open, so the stored one was kept: %w", err)
	}
	defer clear(back)
	if name != own.name || !bytes.Equal(back, plain) {
		return errors.New("the moved envelope does not hold what the stored one held, so the stored one was kept")
	}
	if w.put != nil {
		return w.put(file)
	}
	return atomicfile.Write(w.path, file, 0o600)
}

// putTheSeedsEnvelopeUnderAnotherWrap replaces the seed's file with the same
// envelope under another hardware wrap. It is given the file's bytes, already
// read back and compared, and never a seed.
func putTheSeedsEnvelopeUnderAnotherWrap(dataDir string, file []byte) error {
	return atomicfile.Write(rootSeedPath(dataDir), file, 0o600)
}

// theSeedsStoredWrap is the stored root seed's wrap, when it has one that may
// be moved. A person's root seed on a machine that may not hold one is left
// exactly as it is, as LoadRootSeed leaves it.
func theSeedsStoredWrap(dataDir string) (aStoredWrap, bool) {
	env, err := readEnvelope(dataDir)
	if err != nil || env.Wrap == seedWrapNone {
		return aStoredWrap{}, false
	}
	if aProductionBuild() && aPersonsRootSeed(dataDir, env.Holder) && checkPlacement(dataDir) != nil {
		return aStoredWrap{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(env.Blob)
	if err != nil {
		return aStoredWrap{}, false
	}
	return aStoredWrap{
		path: rootSeedPath(dataDir), what: "root seed", recorded: env.Key, scheme: env.Wrap, blob: blob,
		rebuilt: func(scheme string, blob []byte, name, protection, why string) ([]byte, error) {
			return theSeedsEnvelopeUnderAnotherWrap(env, scheme, blob, name, protection, why)
		},
		readBack: func(file []byte) ([]byte, string, error) {
			var e seedEnvelope
			if jerr := json.Unmarshal(file, &e); jerr != nil || e.V < 1 || e.Wrap == "" || e.Wrap == seedWrapNone {
				return nil, "", errors.New("not a wrapped seed envelope")
			}
			b, derr := base64.StdEncoding.DecodeString(e.Blob)
			if derr != nil {
				return nil, "", derr
			}
			out, uerr := theStoredSeedOutOfItsHardwareWrap(e, b)
			return out, e.Key, uerr
		},
		put: func(file []byte) error { return putTheSeedsEnvelopeUnderAnotherWrap(dataDir, file) },
	}, true
}

// theSeedsEnvelopeUnderAnotherWrap is env with its hardware wrap replaced: the
// wrap's scheme, the wrapped bytes, the key's name and what the envelope says
// protects it. Its version, its gate layer and whose seed it is are kept as
// they are, and the seed inside is not opened, cut or re-sealed.
func theSeedsEnvelopeUnderAnotherWrap(env seedEnvelope, scheme string, blob []byte, name, protection, why string) ([]byte, error) {
	env.Wrap, env.Blob, env.Key = scheme, base64.StdEncoding.EncodeToString(blob), name
	env.Protection, env.Why = protection, why
	return json.Marshal(env)
}

func aPhrasesStoredWrap(slot phraseSlot, dataDir string) (aStoredWrap, bool) {
	env, ok := readPhraseEnvelope(slot, dataDir)
	if !ok || env.Wrap == seedWrapNone {
		return aStoredWrap{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(env.Key)
	if err != nil {
		return aStoredWrap{}, false
	}
	return aStoredWrap{
		path: slot.path(dataDir), what: "recovery phrase key", recorded: env.WrapKey, scheme: env.Wrap, blob: blob,
		rebuilt: func(scheme string, blob []byte, name, protection, _ string) ([]byte, error) {
			e := env
			e.Wrap, e.Key, e.WrapKey = scheme, base64.StdEncoding.EncodeToString(blob), name
			e.Protection, e.Why = protection, ""
			return json.Marshal(e)
		},
		readBack: func(file []byte) ([]byte, string, error) {
			var e phraseEnvelope
			if jerr := json.Unmarshal(file, &e); jerr != nil || e.V < 1 || e.Wrap == "" || e.Wrap == seedWrapNone {
				return nil, "", errors.New("not a wrapped recovery phrase envelope")
			}
			out, uerr := phraseDataKey(e)
			return out, e.WrapKey, uerr
		},
	}, true
}

func aHeldKeysStoredWrap(path string) (aStoredWrap, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return aStoredWrap{}, false
	}
	var env heldKeyEnvelope
	if json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "" || env.Wrap == seedWrapNone ||
		!strings.HasPrefix(env.Holder, holderHeldKey+":") {
		return aStoredWrap{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(env.Key)
	if err != nil {
		return aStoredWrap{}, false
	}
	what := strings.TrimPrefix(env.Holder, holderHeldKey+":")
	return aStoredWrap{
		path: path, what: what + " key", recorded: env.WrapKey, scheme: env.Wrap, blob: blob,
		rebuilt: func(scheme string, blob []byte, name, protection, why string) ([]byte, error) {
			e := env
			e.Wrap, e.Key, e.WrapKey = scheme, base64.StdEncoding.EncodeToString(blob), name
			e.Protection, e.Why = protection, why
			return json.Marshal(e)
		},
		readBack: func(file []byte) ([]byte, string, error) {
			out, wrapped, oerr := OpenKeyHeldUnderTheWrapper(what, file)
			if oerr == nil && !wrapped {
				oerr = errors.New("not a wrapped held key")
			}
			name, _ := HeldKeysWrapKey(file)
			return out, name, oerr
		},
	}, true
}

// SomethingSealedUnderTheGateOpensWith tries open against each thing the profile
// at dataDir holds sealed under a gate key (its root seed, its recovery phrases,
// its registered key files, the record of its controller key). found says there
// is at least one such thing; opened says one of them opened. It changes
// nothing. It is how a gate whose own record is gone tells which name the
// profile was sealed under, without assuming one.
func SomethingSealedUnderTheGateOpensWith(dataDir string, open func(sealed []byte) ([]byte, error)) (found, opened bool) {
	try := func(sealed []byte, err error) bool {
		found = true
		if err != nil {
			return false
		}
		plain, oerr := open(sealed)
		clear(plain)
		return oerr == nil
	}
	if env, err := readEnvelope(dataDir); err == nil && env.Gate != "" {
		blob, derr := base64.StdEncoding.DecodeString(env.Blob)
		if derr == nil && env.Wrap != seedWrapNone {
			blob, derr = theStoredSeedOutOfItsHardwareWrap(env, blob)
		}
		if try(blob, derr) {
			return true, true
		}
	}
	phraseMu.Lock()
	for _, slot := range []phraseSlot{slotInForce, slotMovingTo} {
		env, ok := readPhraseEnvelope(slot, dataDir)
		if !ok || env.Gate == "" {
			continue
		}
		var inner []byte
		dk, err := phraseDataKey(env)
		if err == nil {
			var sealed []byte
			if sealed, err = base64.StdEncoding.DecodeString(env.Sealed); err == nil {
				inner, err = openPhrase(slot.holder, dk, sealed)
			}
		}
		if try(inner, err) {
			phraseMu.Unlock()
			return true, true
		}
	}
	phraseMu.Unlock()
	gateKeyFilesMu.Lock()
	files := map[string]string{}
	for k, v := range gateKeyFiles {
		files[k] = v
	}
	gateKeyFilesMu.Unlock()
	for rel, what := range files {
		held, err := os.ReadFile(filepath.Join(dataDir, rel))
		if err != nil {
			continue
		}
		sealed, _, err := OpenKeyHeldUnderTheWrapper(what+keyUnderGateSuffix, held)
		if errors.Is(err, ErrHeldForSomethingElse) || errors.Is(err, ErrNotAHeldKey) {
			continue // held before it had the gate layer
		}
		if try(sealed, err) {
			return true, true
		}
	}
	if rec, err := readControllerKeyRecord(dataDir); err == nil && rec.Gate == gateScheme {
		sealed, derr := base64.StdEncoding.DecodeString(rec.Public)
		if try(sealed, derr) {
			return true, true
		}
	}
	return found, false
}
