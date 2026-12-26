package secureenclave

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"

	"identity-agent-core/atomicfile"
)

// Root-seed protection at rest.
//
// The root keystore seed is the derivation root for every HD key the agent mints
// (pairwise contact keys, login relationships, asset signing, audit signing) and
// for the credential-vault key. Two invariants govern how it is stored:
//
//  1. The seed's at-rest file is WRAPPED under a hardware-held key where the
//     platform has one (Secure Enclave today; TPM/StrongBox/TEE behind the same
//     seam later). The hardware key never leaves its element; the seed file alone
//     is useless off-device.
//
//     CORRECTED 2026-08-31, AND CLOSED SINCE: until then only darwin arm64 with
//     cgo had a wrapper, and on macOS it could not persist its key, so the seed
//     was stored in the clear on every target but iOS. Now each supported
//     target has one behind this seam: iOS (keychain-held Secure Enclave key,
//     seedwrap_ios.go), macOS (Secure Enclave key blob we hold ourselves,
//     seedwrap_darwin_sep.go), Windows (TPM RSA key via the Platform Crypto
//     Provider, seedwrap_windows.go) and Android (the app's StrongBox/TEE
//     Keystore key, seedwrap_host.go). A target without one, or a machine whose
//     hardware does not work, says so: announceIfStoredInTheClear below is what
//     reports a seed that could have been protected and was not.
//  2. Hardware is a device-local confidentiality layer, NEVER part of recovery.
//     The seed is included (plaintext, inside the encrypted payload) in backup
//     archives, so recovery = mnemonic -> open archive -> reseat seed on the new
//     device, where it is re-wrapped under that device's own hardware key. Losing
//     the hardware key (or the whole device) must never lose anything a backup +
//     mnemonic cannot restore.
//
// Wrapping protects the file at rest — disk theft, file exfiltration, other-user
// reads. It does not (and cannot) protect against code running as the same user
// on the unlocked device; that is the OS trust boundary, addressed by code
// signing and sealed infrastructure, not by storage.

// SeedWrapper seals/opens the root seed under a platform-held key.
type SeedWrapper interface {
	// Available reports whether the platform key is usable in this process
	// (hardware present, process entitled). Checked at store time; when false the
	// seed is stored unwrapped, exactly as before this layer existed.
	Available() bool
	// Scheme names the wrap format, recorded in the envelope (e.g. "se-ecies-p256").
	Scheme() string
	Wrap(plain []byte) ([]byte, error)
	Unwrap(blob []byte) ([]byte, error)
}

// wrapperOpensScheme says whether w opens a seed stored under scheme. Normally
// that is its own scheme; a wrapper whose label names the hardware level (the
// app's Keystore key) opens any level it wrote.
func wrapperOpensScheme(w SeedWrapper, scheme string) bool {
	if w.Scheme() == scheme {
		return true
	}
	if o, ok := w.(interface{ opensScheme(string) bool }); ok {
		return o.opensScheme(scheme)
	}
	return false
}

// platformSeedWrapper is provided per-platform (nil where no hardware wrapper
// exists). Tests may override.
var platformSeedWrapper = newPlatformSeedWrapper

// SeedWrapAvailable reports whether this platform can actually wrap the root
// seed under a hardware-held key, right now, in this process.
//
// It exists so that anything telling a user their keys are hardware-protected
// has to ask the code that would do the protecting, rather than inferring it
// from a device node being present. Those are different questions: a TPM chip
// can be installed and usable while nothing whatsoever is wrapped by it, which
// is exactly the state a platform is in before its wrapper is written.
//
// A false security indicator is worse than an absent one, because it is the one
// somebody relies on.
func SeedWrapAvailable() bool {
	w := platformSeedWrapper()
	return w != nil && w.Available()
}

// SeedWrapScheme names the wrap format in use, or "none" when the seed is
// stored unwrapped. Returned alongside the boolean so a caller can say WHY
// rather than only that.
func SeedWrapScheme() string {
	w := platformSeedWrapper()
	if w == nil || !w.Available() {
		return seedWrapNone
	}
	return w.Scheme()
}

const seedWrapNone = "none"

// SeedWrapNow is SeedWrapAvailable and SeedWrapScheme from one check of the
// wrapper, so the two describe the same moment. Asking them separately checks
// twice, which on a phone is two attestation verifications, and the answer can
// change in between.
func SeedWrapNow() (available bool, scheme string) {
	w := platformSeedWrapper()
	if w == nil || !w.Available() {
		return false, seedWrapNone
	}
	return true, w.Scheme()
}

// seedEnvelope is the self-describing on-disk form of root_seed.key. A legacy
// file (raw seed bytes, pre-envelope) is detected by failing to parse as this
// envelope and is migrated on first load.
//
// Protection and Why say what protects the seed, in words rather than only as a
// scheme name, so the file describes itself truthfully: "hardware-wrapped",
// "sealed-volume" (the sealed machine's encrypted volume), or "unwrapped" with
// the reason. Older files lack them and are read by Wrap alone.
type seedEnvelope struct {
	V          int    `json:"v"`
	Wrap       string `json:"wrap"`
	Blob       string `json:"blob"`
	Protection string `json:"protection,omitempty"`
	Why        string `json:"why,omitempty"`
	// Holder says whose seed this is: a person's root identity or the machine's
	// own. Older files lack it. It exists so that a root identity found where it
	// should not be can be told apart from a machine's own seed, which is
	// legitimately held unwrapped on a desktop.
	Holder string `json:"holder,omitempty"`
	// Gate names the gate layer the blob is sealed under before the hardware
	// wrap (ADR-074). Empty on a v1 envelope.
	Gate string `json:"gate,omitempty"`
	// Key names the per-profile hardware key the blob is wrapped under (ADR-074
	// section 3). Empty is the device-wide key every earlier envelope used.
	Key string `json:"key,omitempty"`
}

const (
	holderIdentity = "identity"
	holderDevice   = "device"
)

// What protects a stored seed, as recorded in the envelope.
const (
	ProtectionHardwareWrapped = "hardware-wrapped"
	ProtectionSealedVolume    = "sealed-volume"
	ProtectionUnwrapped       = "unwrapped"
)

// RootSeedProtection reports what the stored seed's envelope says protects it:
// the protection kind, the scheme and, for an unwrapped seed, why. It reads the
// envelope only; it does not open the seed.
func RootSeedProtection(dataDir string) (protection, scheme, why string, err error) {
	raw, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return "", "", "", err
	}
	var env seedEnvelope
	if jerr := json.Unmarshal(raw, &env); jerr != nil || env.V < 1 || env.Wrap == "" {
		return ProtectionUnwrapped, seedWrapNone, "legacy seed file with no envelope", nil
	}
	p := env.Protection
	if p == "" {
		if env.Wrap == seedWrapNone {
			p = ProtectionUnwrapped
		} else {
			p = ProtectionHardwareWrapped
		}
	}
	return p, env.Wrap, env.Why, nil
}

// ErrNoRootSeed is LoadRootSeed's answer when no root seed was ever stored
// here. Every other failure means a seed exists and could not be read, which
// is never a reason to make a new one: that would replace the only copy.
var ErrNoRootSeed = errors.New("no root keystore seed has been stored here")

func rootSeedPath(dataDir string) string {
	return filepath.Join(dataDir, "secureenclave", "root_seed.key")
}

// unwrappedSeedWarning holds the unwrapped-seed line to one per process.
var unwrappedSeedWarning sync.Once

// whyNotWrapped names which of the two gaps this build has, because the remedy
// differs entirely: a wrapper nobody has written yet, or one that is there and
// cannot get at the hardware.
func whyNotWrapped() string {
	w := platformSeedWrapper()
	switch {
	case w == nil:
		if thisIsAPhone() {
			return noSeedWrapHostWhy
		}
		return "no seed wrapper is compiled in for this platform"
	case !w.Available() && w.Scheme() == SealedVolumeScheme:
		if sv, ok := w.(sealedVolumeWrapper); ok {
			return sv.whyUnavailable()
		}
		return "this build has no hardware seed wrapper for this platform, and the " +
			"sealed-volume protection applies only inside a sealed machine"
	case !w.Available():
		if hw, ok := w.(hostedSeedWrapper); ok {
			if why := hw.whyNotAttested(); why != "" {
				return "the app's Keystore key cannot be used for the seed: " + why
			}
		}
		return "the " + w.Scheme() + " wrapper is compiled in and cannot use the hardware"
	default:
		return "the " + w.Scheme() + " wrapper is available and this seed was not put through it"
	}
}

// storeDeviceLocalSeed persists a seed that belongs to THIS MACHINE and to no
// person. It is what acts 2 and 3 write with (MakeThisMachinesOwnSeed,
// ReplaceThisMachinesSeedWithARestoredOne) and nothing else calls it.
//
// It must never be given the seed that is a PERSON's root identity, the one
// their recovery phrase reproduces. That goes through StoreIdentityRootSeed,
// which refuses to write it where it cannot be protected.
//
// IN A PRODUCTION BUILD IT MUST BE WRAPPED TOO, ON EVERY PLATFORM. A machine
// paired to an identity kept elsewhere still holds a seed of its own, and a
// plain file there is the failure this layer exists to stop: a Windows machine
// with no TPM, a macOS build without the Secure Enclave wrapper, a phone whose
// front end registers no key. It is refused, with nothing written, where there
// is no working wrapper. A development build may store it unwrapped, and says
// so.
func storeDeviceLocalSeed(dataDir string, seed []byte) error {
	return storeSeedAs(dataDir, seed, platformSeedWrapper(), !isDevBuild(), holderDevice)
}

// storeSeed writes the seed envelope. With requireWrap, a seed that cannot be
// wrapped is an error and NOTHING is written: the plaintext envelope is not
// reachable from that call, by construction rather than by a caller remembering.
func storeSeed(dataDir string, seed []byte, w SeedWrapper, requireWrap bool) error {
	return storeSeedAs(dataDir, seed, w, requireWrap, "")
}

// storeSeedAs is storeSeed that records whose seed it is.
func storeSeedAs(dataDir string, seed []byte, w SeedWrapper, requireWrap bool, holder string) error {
	return storeSeedSealedBy(dataDir, seed, w, requireWrap, holder, nil)
}

// storeSeedSealedBy is storeSeedAs with the gate layer's sealer given. With seal
// nil the profile's own gate decides: a gated profile's seed is always sealed
// under its key, and a locked one is not written at all.
func storeSeedSealedBy(dataDir string, seed []byte, w SeedWrapper, requireWrap bool, holder string, seal func([]byte) ([]byte, error)) error {
	var had *seedEnvelope
	if env, err := readEnvelope(dataDir); err == nil {
		had = &env
	}
	env, err := theEnvelopeOfASeed(dataDir, seed, w, requireWrap, holder, seal, had)
	if err != nil {
		return err
	}
	data, err := json.Marshal(env)
	if err != nil {
		return err
	}
	p := rootSeedPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	// Atomic replace so a crash mid-write can never leave a corrupt (or half
	// plaintext) seed file.
	if err := atomicfile.Write(p, data, 0600); err != nil {
		return err
	}

	// AFTER THE SEED IS ON DISK, AND ONLY THEN.
	//
	// This was a defer, which ran on every exit — including the wrap failure,
	// the round-trip failure and both write failures, where env.Wrap is still
	// "none" and nothing was written. So it announced an unwrapped seed for a
	// store that never happened; and because the warning is held to one per
	// process, that false line was the only one the process would ever emit,
	// silencing the real unwrapped store that came next. A warning that lies
	// and then silences itself is worse than no warning, which is the thing
	// this whole line exists to say about a seed in the clear.
	announceIfStoredInTheClear(env.Wrap)
	return nil
}

// theEnvelopeOfASeed is the envelope storeSeedSealedBy writes, had the one it
// replaces, nil where there is none. It writes nothing.
func theEnvelopeOfASeed(dataDir string, seed []byte, w SeedWrapper, requireWrap bool, holder string,
	seal func([]byte) ([]byte, error), had *seedEnvelope) (seedEnvelope, error) {
	if len(seed) < 32 {
		return seedEnvelope{}, fmt.Errorf("root seed must be at least 32 bytes")
	}
	toStore := seed
	if len(toStore) > 64 {
		toStore = toStore[:64]
	}
	gateName := ""
	if seal == nil {
		sealer, gated, err := theGateForThisSeedToStore(dataDir)
		if err != nil {
			return seedEnvelope{}, err
		}
		if gated {
			seal = sealer.Seal
		}
	}
	if seal != nil {
		sealed, err := seal(toStore)
		if err != nil {
			return seedEnvelope{}, fmt.Errorf("seal the root seed under the gate key: %w", err)
		}
		toStore, gateName = sealed, gateScheme
	}

	// The hardware key is the profile's own where the platform can name one;
	// where that one cannot be used, the key the seed stored here is under, or
	// the one the profile was opened under (theKeysToWriteUnder).
	var second *string
	if had != nil && had.Wrap != seedWrapNone {
		second = &had.Key
	} else if name, known := openedUnderOf(dataDir); known {
		second = &name
	}
	keys := theKeysToWriteUnder(w, dataDir, profileOf(dataDir), second)
	works := anyOfTheseWorksAt(keys, dataDir)
	// Why an unwrapped envelope is being written, said in the file itself.
	why := whyNotWrapped()
	env := seedEnvelope{V: 1, Wrap: seedWrapNone, Blob: base64.StdEncoding.EncodeToString(toStore),
		Protection: ProtectionUnwrapped, Why: why, Holder: holder, Gate: gateName}
	if gateName != "" {
		env.V = 2
	}
	if requireWrap && !works {
		return seedEnvelope{}, cannotLiveHere(detectCapability(), "this machine has no working seed wrapper, "+
			"so the seed could only be written as a plain file")
	}
	// SAY WHICH ONE HAPPENED. Storing wrapped and storing in the clear look
	// identical from outside this function, and the second is the failure
	// everything upstream exists to prevent — so a machine that could have
	// protected this seed and did not says so, once, at the moment it does it.
	//
	// The two questions are different and both are asked here. DetectCapability
	// answers whether the HARDWARE can protect a key; the wrapper answers
	// whether THIS BUILD uses it to protect the seed. A machine can pass the
	// first and fail the second, which is the case this warns about: our gap,
	// on somebody's hardware, and silent until now.
	if works {
		under, blob, protection, why, err := wrapUnderTheFirstThatWorks(keys, dataDir, "root seed", toStore)
		if err != nil {
			return seedEnvelope{}, err
		}
		env = seedEnvelope{V: 1, Wrap: under.w.Scheme(), Blob: base64.StdEncoding.EncodeToString(blob),
			Protection: protection, Why: why, Holder: holder, Gate: gateName, Key: under.name}
		if gateName != "" {
			env.V = 2
		}
	}
	if requireWrap && env.Wrap == seedWrapNone {
		return seedEnvelope{}, cannotLiveHere(detectCapability(), "the seed would have been written unwrapped")
	}

	return env, nil
}

// wrapAndCheck wraps secret under w and refuses a wrap that cannot be trusted:
// one that hands the secret back inside its output, or that does not open to the
// same bytes. Nothing is written by it, so a caller that gets an error has
// stored nothing. what names the secret in the errors. why is the wrapper's own
// caveat, when a check let something through unchecked (a development build
// with no revocation list), for the caller to record beside the wrapped bytes.
//
// The one place this is done: the root seed and every small key held under the
// wrapper (KeyToHoldUnderTheWrapper) go through it, so a check added here
// reaches both.
func wrapAndCheck(w SeedWrapper, what string, secret []byte) (blob []byte, protection, why string, err error) {
	blob, err = w.Wrap(secret)
	if err != nil {
		return nil, "", "", fmt.Errorf("wrap %s (%s): %w", what, w.Scheme(), err)
	}
	// A wrapper that hands the secret back inside its output has protected
	// nothing, and recording it as hardware-wrapped would be the false
	// statement this layer exists to stop.
	if len(blob) == 0 || wrapLeaksTheSeed(w, blob, secret) {
		return nil, "", "", fmt.Errorf("the %s wrapper returned the %s in the clear, "+
			"so it is not recorded as wrapped", w.Scheme(), what)
	}
	// Never trust a wrap we can't open: verify the round trip before the
	// wrapped form becomes the only copy on disk.
	back, err := w.Unwrap(blob)
	if err != nil || !bytes.Equal(back, secret) {
		return nil, "", "", fmt.Errorf("wrap verification failed (%s): %v", w.Scheme(), err)
	}
	protection = ProtectionHardwareWrapped
	if _, sealed := w.(sealedVolumeWrapper); sealed {
		protection = ProtectionSealedVolume
	}
	if c, ok := w.(interface{ caveat() string }); ok {
		why = c.caveat()
	}
	return blob, protection, why, nil
}

// announceIfStoredInTheClear says, once per process, that a machine which could
// have protected this seed did not.
//
// Once rather than per store: a line printed for the rest of a machine's life
// teaches whoever reads the log to skip it, and this is the line that must not
// be skipped — ask_sign_layer.go records the same reasoning for the same
// reason. Once also keeps the cost bearable, since answering means asking the
// hardware and a seed can be stored on a hot path during recovery.
func announceIfStoredInTheClear(wrap string) {
	if wrap != seedWrapNone {
		return
	}
	unwrappedSeedWarning.Do(func() {
		cap := detectCapability()
		if !cap.RootKeyPermitted() {
			return
		}
		log.Printf("[keystore] this machine can protect a key (%s) and this build did "+
			"not use it: the root seed is stored UNWRAPPED. Anyone who reads the file "+
			"becomes this identity, permanently and undetectably. The hardware is not "+
			"the gap here — %s", cap.String(), whyNotWrapped())
	})
}

// rootIdentityMisplacedWarning holds the misplaced-seed line to one per process.
var rootIdentityMisplacedWarning sync.Once

// aPersonsRootSeed says whether the seed in dataDir is a person's root identity
// rather than the machine's own. The envelope records it (holder); envelopes
// written before that field existed are recognised by the origin the machine
// recorded when the recovery words produced the seed.
func aPersonsRootSeed(dataDir, holder string) bool {
	switch holder {
	case holderIdentity:
		return true
	case holderDevice:
		return false
	}
	return SeedCameFromAPhrase(dataDir)
}

// announceRootIdentityHeldWhereItShouldNotBe says, once per process and loudly,
// that a person's root seed is on this machine and the machine may not hold one
// (a laptop, say, that was given one before the rule existed). It reports
// whether the seed is misplaced, and whether or not it is wrapped: a wrapped seed
// on a Mac is exactly as misplaced as a plaintext one.
//
// It deletes nothing: the file may be the only copy, and what to do about it is
// the owner's decision. A machine's own seed is not this and is never reported.
// It returns the placement refusal when the seed is misplaced, nil otherwise.
// It is only ever non-nil in a production build.
func announceRootIdentityHeldWhereItShouldNotBe(dataDir, holder string) error {
	if isDevBuild() || !aPersonsRootSeed(dataDir, holder) {
		return nil
	}
	// PLACEMENT ONLY. A phone that holds its owner's seed unwrapped is where the
	// seed belongs and is not protected yet; that is reported through
	// ReportSeedProtection and mended by the upgrade in LoadRootSeed, and must
	// not be mistaken for a seed on a machine that may not hold one, which is
	// never re-wrapped.
	err := checkPlacement(dataDir)
	if err == nil {
		return nil
	}
	rootIdentityMisplacedWarning.Do(func() {
		log.Printf("[keystore] *** A PERSON'S ROOT SEED IS STORED HERE, ON A MACHINE THAT MAY NOT HOLD ONE *** "+
			"%v. Anyone who reads the file becomes this identity, permanently and undetectably. "+
			"Nothing has been deleted, and it has not been re-wrapped. Move this identity to a phone or a sealed machine.", err)
	})
	return err
}

// misplacedSeedRefusal is what every use of a person's root seed gets in a
// production build when it is stored unwrapped on a machine that may not hold
// one (owner's rule, 2026-11-05: no production running without hardware key
// protection). It is never re-wrapped there, so unlike existingSeedRefusal it
// does not promise that wrapping will release it: the identity has to move.
func misplacedSeedRefusal(placement error) error {
	reason := placement.Error()
	var e *ErrRootSeedCannotLiveHere
	if errors.As(placement, &e) {
		reason = e.Reason
	}
	return cannotLiveHere(detectCapability(), "a person's root seed is stored unwrapped on this computer, "+
		"which may not hold one, so it is not used. The file is left as it is: "+reason)
}

// aProductionBuild is the build the fail-closed rule for an already-stored
// unwrapped seed applies to: every platform, any build that is not a development
// build. Refusing to USE a seed does not touch it, so the rule needs no opt-in;
// the opt-in (TPMWrapExistingSeedEnv) governs only the act of wrapping one.
func aProductionBuild() bool { return !isDevBuild() }

// existingSeedRefusal is what every use of an unwrapped seed gets in a
// production build, on any platform, until the seed is wrapped.
func existingSeedRefusal(reason string) error {
	return cannotLiveHere(detectCapability(), "the root seed on this computer was stored unwrapped and is "+
		"not used until it is under the hardware key: "+reason)
}

// ProtectExistingSeed is called once when the core launches. A root seed stored
// unwrapped before the hardware rule is wrapped now, when the hardware is usable.
// It returns the root-seed refusal while the seed is still unwrapped in a
// production build, so the caller can say so; it returns nil when
// there is no seed, when the seed is protected, and in every other build (which
// keeps running, flagged by ReportSeedProtection).
func ProtectExistingSeed(dataDir string) error {
	if _, err := LoadRootSeed(dataDir); err != nil && IsRootSeedRefusal(err) {
		return err
	}
	return nil
}

// LoadRootSeed reads the root keystore seed, unwrapping it when stored under a
// platform key. A legacy raw-bytes file is migrated to the envelope form (and
// wrapped, when hardware is usable) on first load.
func LoadRootSeed(dataDir string) ([]byte, error) {
	// A gated profile that is locked has no seed to give, whatever is on disk:
	// not even a v1 envelope left from before the gate (ADR-074 section 2).
	sealer, _, lerr := theGateForThisSeed(dataDir)
	if lerr != nil {
		return nil, lerr
	}
	p := rootSeedPath(dataDir)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrNoRootSeed, err)
	}
	if err != nil {
		return nil, fmt.Errorf("root keystore seed not available in secure storage: %w", err)
	}

	var env seedEnvelope
	if jerr := json.Unmarshal(raw, &env); jerr != nil || env.V < 1 || env.Wrap == "" {
		// Legacy pre-envelope file: the raw seed bytes themselves.
		if len(raw) < 32 {
			return nil, fmt.Errorf("invalid root seed size")
		}
		if isWhatDamageLeaves(raw) {
			return nil, ErrTheSeedIsDamaged
		}
		seed := raw
		// The legacy file carries no holder; a partial envelope might. Keep
		// whichever is known, so migration does not turn a person's root into
		// an unlabelled seed.
		holder := env.Holder
		if holder == "" && SeedCameFromAPhrase(dataDir) {
			holder = holderIdentity
		}
		if perr := announceRootIdentityHeldWhereItShouldNotBe(dataDir, holder); perr != nil {
			// Misplaced: reported, kept as it is, never re-wrapped into looking
			// legitimate, and (this being a production build) not served.
			return nil, misplacedSeedRefusal(perr)
		}
		// A production build never serves a seed it could not wrap
		// (requireWrap), so a failed migration is a refusal, not a log line.
		requireWrap := aProductionBuild()
		if w := platformSeedWrapper(); !mayWrapAnExistingSeed(w) {
			log.Printf("[secureenclave] legacy root seed left as it is: %s", whyAnExistingSeedIsNotWrapped(w))
			if requireWrap {
				return nil, existingSeedRefusal(whyAnExistingSeedIsNotWrapped(w))
			}
		} else if merr := storeSeedAs(dataDir, seed, w, requireWrap, holder); merr != nil {
			// Keep serving the legacy file rather than risk the only copy,
			// except where production forbids serving it unwrapped.
			log.Printf("[secureenclave] root seed migration deferred: %v", merr)
			if requireWrap {
				return nil, existingSeedRefusal(merr.Error())
			}
		} else {
			log.Printf("[secureenclave] root seed migrated to envelope storage")
		}
		return seed, nil
	}

	blob, err := base64.StdEncoding.DecodeString(env.Blob)
	if err != nil {
		return nil, fmt.Errorf("root seed envelope corrupt: %w", err)
	}
	if env.Gate != "" {
		if !gateSchemeOf(env) {
			return nil, errGateUnknown(env)
		}
		if sealer == nil {
			// Sealed under a gate this profile no longer has, or opened with no
			// gate installed: there is no key to open it with.
			return nil, ErrIdentityLocked
		}
	}
	// A person's root seed on a machine that may not hold one is said loudly
	// whether or not it is wrapped, and is never re-wrapped below.
	placement := announceRootIdentityHeldWhereItShouldNotBe(dataDir, env.Holder)
	misplaced := placement != nil
	if env.Wrap == seedWrapNone {
		if env.Gate != "" {
			opened, oerr := sealer.Open(blob)
			if oerr != nil || len(opened) < 32 {
				return nil, fmt.Errorf("root seed does not open under the gate key: %v", oerr)
			}
			return opened, nil
		}
		if len(blob) < 32 {
			return nil, fmt.Errorf("invalid root seed size")
		}
		// Opportunistic upgrade: if hardware became usable since the seed was
		// stored (e.g. a signed build replacing a dev build), wrap it now.
		w := platformSeedWrapper()
		if !misplaced && wrapperWorksAt(w, dataDir) && mayWrapAnExistingSeed(w) {
			holder := env.Holder
			if holder == "" && SeedCameFromAPhrase(dataDir) {
				holder = holderIdentity
			}
			if merr := storeSeedAs(dataDir, blob, w, false, holder); merr != nil {
				log.Printf("[secureenclave] root seed wrap upgrade deferred: %v", merr)
			} else {
				log.Printf("[secureenclave] root seed upgraded to %s wrapping", w.Scheme())
				return blob, nil
			}
		}
		// FAIL CLOSED (owner's rule, 2026-11-05): a seed stored unwrapped before
		// the rule is not served by a production build, on any platform, until it
		// has been wrapped. Every use of it gets the root-seed refusal, so nothing is minted
		// or signed from a seed that is a plain file; it is wrapped as soon as the
		// app supplies its key (ProtectExistingSeed at launch, or the next open).
		// A development build keeps serving it and is flagged not functional yet
		// in ReportSeedProtection.
		//
		// A MISPLACED ONE IS REFUSED TOO. It is never re-wrapped (above), so it
		// gets its own refusal, which says the identity has to move rather than
		// that wrapping will release it. Only a production build reaches here
		// with one: in development announceRootIdentityHeldWhereItShouldNotBe
		// reports nothing and the seed is served, flagged.
		if misplaced {
			return nil, misplacedSeedRefusal(placement)
		}
		if aProductionBuild() {
			return nil, existingSeedRefusal(whyNotWrappedAt(dataDir))
		}
		return blob, nil
	}

	seed, err := theStoredSeedOutOfItsHardwareWrap(env, blob)
	if err != nil {
		return nil, err
	}
	if env.Gate != "" {
		opened, oerr := sealer.Open(seed)
		if oerr != nil {
			return nil, fmt.Errorf("root seed does not open under the gate key: %w", oerr)
		}
		seed = opened
	}
	if len(seed) < 32 {
		return nil, fmt.Errorf("invalid root seed size after unwrap")
	}
	return seed, nil
}

// theStoredSeedOutOfItsHardwareWrap opens the hardware wrap of a stored seed
// whose envelope says it has one: blob is what the envelope holds, and the
// answer is what was wrapped, which for a gated profile is still sealed under
// its gate key. It is opened under the key it was written under: the one the
// envelope names, or the device-wide one an earlier envelope names by leaving
// that empty. It never makes a key.
func theStoredSeedOutOfItsHardwareWrap(env seedEnvelope, blob []byte) ([]byte, error) {
	w := platformSeedWrapper()
	if w == nil || !wrapperOpensScheme(w, env.Wrap) {
		return nil, fmt.Errorf("root seed is wrapped with %q, which this build/platform cannot open — restore from a backup archive with the seed phrase", env.Wrap)
	}
	w, err := wrapperThatOpens(w, env.Key)
	if err != nil {
		return nil, err
	}
	out, err := w.Unwrap(blob)
	if err != nil {
		return nil, fmt.Errorf("root seed unwrap failed (%s) — the device key may be gone; restore from a backup archive with the seed phrase: %w", env.Wrap, err)
	}
	return out, nil
}

// readEnvelope parses the stored seed envelope.
func readEnvelope(dataDir string) (seedEnvelope, error) {
	var env seedEnvelope
	raw, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return env, err
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.V < 1 || env.Wrap == "" {
		return seedEnvelope{}, fmt.Errorf("root seed envelope unreadable")
	}
	return env, nil
}
