package secureenclave

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
)

// A small key, held the way the root seed is: under the platform wrapper where
// this machine has one.
//
// Callers that keep their own secrets on disk (the backup credential store holds
// a cloud sign-in token this way) need a key for them that is not itself a plain
// file beside them. This is the seed's wrapper, used for that: the caller keeps
// the returned bytes wherever it keeps its files, and gives them back to
// OpenKeyHeldUnderTheWrapper to get the key again.
//
// It does not refuse where there is no wrapper, unlike the root seed. A token
// to one person's cloud drive is not an identity, and a machine that cannot
// protect a key says so in the envelope and in the log instead of being unable
// to back up at all. Where a wrapper works, it is always used.

const holderHeldKey = "held-key"

type heldKeyEnvelope struct {
	V          int    `json:"v"`
	Wrap       string `json:"wrap"`
	Key        string `json:"key"` // wrapped by the platform, or in the clear when Wrap is "none"
	Protection string `json:"protection,omitempty"`
	Why        string `json:"why,omitempty"`
	Holder     string `json:"holder"`
	// WrapKey names the per-profile hardware key the key is wrapped under, "" for
	// the device-wide one (a_wrapping_key_per_profile.go).
	WrapKey string `json:"wrap_key,omitempty"`
}

// ErrNotAHeldKey is OpenKeyHeldUnderTheWrapper's answer to bytes that are not
// an envelope written by KeyToHoldUnderTheWrapper, so a caller can tell a key
// it stored before this existed from a damaged one.
var ErrNotAHeldKey = errors.New("not a held-key envelope")

// ErrHeldForSomethingElse is OpenKeyHeldUnderTheWrapper's answer to an envelope
// written for another use: the bytes are a held key, and not the one asked for.
var ErrHeldForSomethingElse = errors.New("this key was held for something else")

// ErrWouldBeHeldUnwrapped is the refusal to hold a key that must be wrapped
// where no hardware key could wrap it. Nothing was written.
var ErrWouldBeHeldUnwrapped = errors.New("no hardware key could wrap this key, and it is never held unwrapped")

// KeyToHoldUnderTheWrapper returns the bytes to store for key. what names the
// use and is bound into the envelope, so an envelope for one use does not open
// as another's.
func KeyToHoldUnderTheWrapper(dataDir, what string, key []byte) ([]byte, error) {
	return holdAKey(dataDir, "", nil, what, key, false)
}

// KeyToHoldUnderTheProfilesKey is KeyToHoldUnderTheWrapper under the hardware
// key of the named profile, where the platform holds one per profile. An empty
// profile, or a platform with one key, is the device-wide key.
//
// second names the key to use when the profile's own cannot be (see
// theKeysToWriteUnder), nil when there is none. With mustWrap, a key that no
// hardware key could wrap is refused with ErrWouldBeHeldUnwrapped and nothing
// is returned to store: the caller holds a key that opens an identity.
func KeyToHoldUnderTheProfilesKey(dataDir, profile string, second *string, what string, key []byte, mustWrap bool) ([]byte, error) {
	return holdAKey(dataDir, profile, second, what, key, mustWrap)
}

func holdAKey(dataDir, profile string, second *string, what string, key []byte, mustWrap bool) ([]byte, error) {
	if len(key) == 0 {
		return nil, fmt.Errorf("no key to hold")
	}
	env := heldKeyEnvelope{V: 1, Wrap: seedWrapNone, Key: base64.StdEncoding.EncodeToString(key),
		Protection: ProtectionUnwrapped, Why: whyNotWrappedAt(dataDir), Holder: holderHeldKey + ":" + what}
	under, blob, protection, why, err := wrapUnderTheFirstThatWorks(
		theKeysToWriteUnder(platformSeedWrapper(), dataDir, profile, second), dataDir, what+" key", key)
	switch {
	case err == nil:
		env.Wrap, env.Key, env.Protection, env.Why = under.w.Scheme(), base64.StdEncoding.EncodeToString(blob), protection, why
		env.WrapKey = under.name
	case mustWrap:
		return nil, fmt.Errorf("%w: %v", ErrWouldBeHeldUnwrapped, err)
	case !errors.Is(err, errNoKeyWorksHere):
		return nil, err
	default:
		log.Printf("[secureenclave] the %s key is held UNWRAPPED: %s", what, env.Why)
	}
	return json.Marshal(env)
}

// HeldKeysWrapKey reads, from a held key's envelope alone, the name of the
// hardware key it says it is wrapped under ("" is the device-wide key). wrapped
// is false for an envelope that is not wrapped or cannot be read. It opens
// nothing and asks the platform nothing.
func HeldKeysWrapKey(held []byte) (name string, wrapped bool) {
	var env heldKeyEnvelope
	if json.Unmarshal(held, &env) != nil || env.V < 1 || env.Wrap == "" || env.Wrap == seedWrapNone {
		return "", false
	}
	return env.WrapKey, true
}

// OpenKeyHeldUnderTheWrapper returns the key KeyToHoldUnderTheWrapper made
// held. wrapped says whether the platform wrapper protects it, so a caller
// holding an unwrapped one can put it through the wrapper when one appears.
func OpenKeyHeldUnderTheWrapper(what string, held []byte) (key []byte, wrapped bool, err error) {
	var env heldKeyEnvelope
	if jerr := json.Unmarshal(held, &env); jerr != nil || env.V < 1 || env.Wrap == "" {
		return nil, false, ErrNotAHeldKey
	}
	if env.Holder != holderHeldKey+":"+what {
		return nil, false, ErrHeldForSomethingElse
	}
	k, err := base64.StdEncoding.DecodeString(env.Key)
	if err != nil {
		return nil, false, fmt.Errorf("%w: its key is damaged: %v", ErrNotAHeldKey, err)
	}
	if env.Wrap == seedWrapNone {
		return k, false, nil
	}
	w := platformSeedWrapper()
	if w == nil || !wrapperOpensScheme(w, env.Wrap) {
		return nil, true, fmt.Errorf("the %s key is wrapped with %q, which this build/platform cannot open", what, env.Wrap)
	}
	if w, err = wrapperThatOpens(w, env.WrapKey); err != nil {
		return nil, true, err
	}
	if k, err = w.Unwrap(k); err != nil {
		return nil, true, fmt.Errorf("%s key unwrap failed (%s): %w", what, env.Wrap, err)
	}
	return k, true, nil
}

// TheWrapperWorksHere reports whether a key given to KeyToHoldUnderTheWrapper
// would be wrapped on this machine.
func TheWrapperWorksHere(dataDir string) bool {
	return wrapperWorksAt(platformSeedWrapper(), dataDir)
}

// HeldKeyIsWrapped reads what a held key's envelope says about itself, without
// opening it and without asking the platform anything: true when the platform
// wrapper protected the key when it was written. It is the cheap way to report
// protection, where TheWrapperWorksHere on a phone is an attestation check.
func HeldKeyIsWrapped(held []byte) bool {
	var env heldKeyEnvelope
	if json.Unmarshal(held, &env) != nil || env.V < 1 {
		return false
	}
	return env.Wrap != "" && env.Wrap != seedWrapNone
}
