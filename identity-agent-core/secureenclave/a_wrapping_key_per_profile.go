package secureenclave

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"runtime"
	"strings"
)

// A WRAPPING KEY OF A PROFILE'S OWN (ADR-074 section 3, "per-profile key name").
//
// Until this, every profile on a device was wrapped under one hardware key: one
// Secure Enclave key on iOS, one TPM key on Windows, one Keystore key on
// Android. A device carries several people, and the hardware layer of one
// profile must not be the hardware layer of the others, so each platform's
// wrapper can now name a key per profile.
//
// What the name is for, by platform:
//
//	iOS      the keychain application tag of the Secure Enclave key
//	Android  the Keystore alias the app generates the key under
//	Windows  the persisted key's name inside the Platform Crypto Provider
//	macOS    nothing: the wrapper already makes a key per wrap and keeps its blob
//	         inside the wrapped bytes, so it is per profile by construction
//
// The name is recorded in what was wrapped (the seed envelope's "key", a held
// key's "wrap_key"), so a reader opens it under the key it was written under and
// never has to be told. Empty means the device-wide key that every envelope
// written before this used; it stays the key such an envelope opens with, and it
// is not deleted here (ADR-074 section 6: that is the one point of no return and
// it is its own, last, step).

// ErrWrappingKeyGone is a wrapper's answer when the hardware key something was
// wrapped under is not on this device. Opening never makes a key in its place:
// a new key under the old name opens nothing the old one wrapped, and would
// turn a missing key into a decryption failure that names no cause. Only
// wrapping (and a wrapper's own Available check) makes a key. It is returned
// where a wrapper holds a key by name in the platform: iOS and Windows today.
// The key Android's host holds and macOS's key carried inside each blob report a
// missing key in their own words.
var ErrWrappingKeyGone = errors.New("the hardware key this was wrapped under is not on this device")

// PerProfileKeys is what a platform wrapper implements to hold a key per
// profile. A wrapper that does not (the sealed-volume wrapper, a test double) is
// used device-wide, exactly as before.
type PerProfileKeys interface {
	// KeyNameFor is the name of the key for this profile, in this platform's own
	// naming. It is built by ProfileKeyName so that it has one spelling. What it
	// is given is the profile's scope (theKeyScope): the profile's id, and on a
	// platform whose keys outlive the installation the data directory as well.
	KeyNameFor(profile string) string
	// ForKey is the wrapper that uses the key of that name, making it on first
	// use where the platform needs it made. It is a wrapper like the one it came
	// from in every other respect.
	ForKey(name string) SeedWrapper
}

// ProfileKeyName is the one spelling of a per-profile key name: the platform's
// base name, a dot, and a short digest of what the key is for (theKeyScope: the
// profile's id, and on Windows its data directory too). The digest, not the id,
// so a name never carries a character a keychain tag, a Keystore alias or a TPM
// key name may refuse, and never grows with the id. 16 hex digits is 64 bits:
// enough that two profiles on one device do not share a key, which is what is
// being kept apart; the name is not a secret.
//
// THIS IS THE SECOND SPELLING. The first (".p-" and another digest text) named
// every profile of a device alike, because every profile was then called by the
// last element of its data directory, "data". A name made here can never equal
// one made then, whatever the id, so the key those profiles shared is nobody's
// own key and is never taken as a sign that a profile has a gate. What was
// wrapped under a name of the first spelling still opens: an envelope records
// the name it was wrapped under, and a reader uses that.
func ProfileKeyName(base, scope string) string {
	sum := sha256.Sum256([]byte("identity-agent wrapping key of one profile, second spelling|" + scope))
	return base + ".k-" + hex.EncodeToString(sum[:8])
}

// keysOutliveTheInstallation is true where the platform keeps named keys for the
// person's account and not for the installation that made them: the Windows
// Platform Crypto Provider. Two installations there (two Identity Agent
// apps on one Windows computer, or one installed twice) would otherwise give the same id the same key.
var keysOutliveTheInstallation = runtime.GOOS == "windows"

// UseKeysThatBelongToTheInstallation makes key names depend on the id alone, as
// on every platform but Windows, and returns the function that puts it back.
// For tests that compare key names and must say the same on every system.
func UseKeysThatBelongToTheInstallation() (restore func()) {
	prev := keysOutliveTheInstallation
	keysOutliveTheInstallation = false
	return func() { keysOutliveTheInstallation = prev }
}

// theKeyScope is what a profile's hardware key is named for: the profile's id,
// and where keysOutliveTheInstallation its data directory as well (absolute,
// cleaned, lower case, since Windows does not tell case apart). "" for no
// profile.
func theKeyScope(profile, dataDir string) string {
	if profile == "" || !keysOutliveTheInstallation {
		return profile
	}
	dir, err := filepath.Abs(dataDir)
	if err != nil {
		dir = filepath.Clean(dataDir)
	}
	return profile + "|" + strings.ToLower(dir)
}

// profileOf says which profile owns the data directory, or "" when none has a
// gate open there. It is installed by the gate, which is the one place that
// knows.
var profileOf = func(dataDir string) string { return "" }

// UseProfileLookup installs the lookup that names the profile of a data
// directory, and returns the function that puts the previous one back.
func UseProfileLookup(f func(dataDir string) string) (restore func()) {
	prev := profileOf
	profileOf = f
	return func() { profileOf = prev }
}

// openedUnderOf names the hardware key the profile at dataDir was opened under
// in this run: the name recorded in the copy of its gate key that opened it
// ("" is the device-wide key). known is false when the profile is not open or
// its copy was not wrapped. Installed by the gate.
var openedUnderOf = func(dataDir string) (name string, known bool) { return "", false }

// UseOpenedUnderLookup installs openedUnderOf, and returns the function that
// puts the previous one back.
func UseOpenedUnderLookup(f func(dataDir string) (name string, known bool)) (restore func()) {
	prev := openedUnderOf
	openedUnderOf = f
	return func() { openedUnderOf = prev }
}

// aKeyToWrapUnder is a wrapper and the name to record for it ("" for the
// device-wide key).
type aKeyToWrapUnder struct {
	w    SeedWrapper
	name string
}

// theProfilesOwnKey is the hardware key of the named profile: a key of its own
// where the platform names one, and otherwise base as it came, recorded with no
// name (a Mac, whose wrapper makes a key per wrap; a sealed machine; an Identity
// Agent app on an Android phone that registered no per-profile host; and no profile at all).
func theProfilesOwnKey(base SeedWrapper, dataDir, profile string) aKeyToWrapUnder {
	pk, ok := base.(PerProfileKeys)
	if !ok || profile == "" {
		return aKeyToWrapUnder{base, ""}
	}
	name := pk.KeyNameFor(theKeyScope(profile, dataDir))
	if name == "" {
		return aKeyToWrapUnder{base, ""} // the platform has no key of its own to name
	}
	return aKeyToWrapUnder{pk.ForKey(name), name}
}

// TheProfilesOwnKeyName is the name of the hardware key of the named profile on
// this platform, "" where it has none of its own.
func TheProfilesOwnKeyName(dataDir, profile string) string {
	base := platformSeedWrapper()
	if base == nil {
		return ""
	}
	return theProfilesOwnKey(base, dataDir, profile).name
}

// theKeysToWriteUnder is, in order, the keys a write for the profile at dataDir
// may go under.
//
// First the profile's own. Then, when that one cannot be used, the key the thing
// written was under already (second): for a write that replaces an envelope,
// the name that envelope recorded when it was just read; for a file that does
// not exist yet, the name recorded in the copy of the gate key that opened the
// profile. A profile whose own key cannot be made is then still written to,
// wrapped, under a key that was opening it a moment ago, and is not locked out
// by a write that was refused. With no profile named (nothing is open there), a
// replacement stays under the name it recorded.
//
// second is nil when there is no such key: a profile being founded has only its
// own.
func theKeysToWriteUnder(base SeedWrapper, dataDir, profile string, second *string) []aKeyToWrapUnder {
	if base == nil {
		return nil
	}
	if profile == "" {
		if second != nil {
			if w, err := wrapperThatOpens(base, *second); err == nil {
				return []aKeyToWrapUnder{{w, *second}}
			}
		}
		return []aKeyToWrapUnder{{base, ""}}
	}
	own := theProfilesOwnKey(base, dataDir, profile)
	keys := []aKeyToWrapUnder{own}
	if second != nil && *second != own.name {
		if w, err := wrapperThatOpens(base, *second); err == nil {
			keys = append(keys, aKeyToWrapUnder{w, *second})
		}
	}
	return keys
}

// errNoKeyWorksHere is wrapUnderTheFirstThatWorks's answer when none of the keys
// can be used at all, as distinct from a wrap that was tried and failed.
var errNoKeyWorksHere = errors.New("no hardware key works here")

func anyOfTheseWorksAt(keys []aKeyToWrapUnder, dataDir string) bool {
	for _, k := range keys {
		if wrapperWorksAt(k.w, dataDir) {
			return true
		}
	}
	return false
}

// wrapUnderTheFirstThatWorks wraps secret under the first of keys that can be
// used and whose wrap opens again to the same bytes (wrapAndCheck). Nothing is
// written by it.
func wrapUnderTheFirstThatWorks(keys []aKeyToWrapUnder, dataDir, what string, secret []byte) (under aKeyToWrapUnder, blob []byte, protection, why string, err error) {
	var last error
	for i, k := range keys {
		if !wrapperWorksAt(k.w, dataDir) {
			if last == nil {
				last = errNoKeyWorksHere
			}
			continue
		}
		b, p, y, werr := wrapAndCheck(k.w, what, secret)
		if werr != nil {
			last = werr
			continue
		}
		if i > 0 {
			log.Printf("[secureenclave] the %s is wrapped under the hardware key it was under before: this profile's own could not be used (%v)", what, last)
		}
		return k, b, p, y, nil
	}
	if last == nil {
		last = errNoKeyWorksHere
	}
	return aKeyToWrapUnder{}, nil, "", "", last
}

// wrapperThatOpens is the wrapper that opens what was written under key: base
// for "" (the device-wide key), the platform's key of that name otherwise. A
// platform that cannot name keys cannot open one that was.
func wrapperThatOpens(base SeedWrapper, key string) (SeedWrapper, error) {
	if key == "" {
		return base, nil
	}
	pk, ok := base.(PerProfileKeys)
	if !ok {
		return nil, fmt.Errorf("this was wrapped under the per-profile key %q, which this platform cannot name", key)
	}
	return pk.ForKey(key), nil
}
