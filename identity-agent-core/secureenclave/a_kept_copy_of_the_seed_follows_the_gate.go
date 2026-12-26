package secureenclave

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"
)

// RegisterACopyOfTheRootSeed tells this package that the files rel matches (as
// RegisterGateSealedKeyFile's rel) are each a copy of the root seed's own file,
// so that a change of the gate key (the identity secret) seals each again, in its
// own place: under the key that goes, a copy put back would not open.
func RegisterACopyOfTheRootSeed(rel string) {
	registerGateKeyFile(rel, gateKeyFile{what: "kept root seed", seed: true})
}

// ErrTheSeedIsDamaged is a root seed's file that was read and that no later try
// opens either, by what is in the file.
var ErrTheSeedIsDamaged = errors.New("this root seed is damaged, and does not open")

// ErrTheHardwareRefusesTheSeed is that this device's hardware works, and did not open
// this root seed however often it was asked (theHardwareRefuses). It may have been
// cleared, and it may open it at a later start, so this is no damage, and nobody
// removes a seed for it.
var ErrTheHardwareRefusesTheSeed = errors.New("this device's hardware does not open this root seed now")

// CheckTheSeedAt is TheSeedAt for whoever asks only whether it opens.
func CheckTheSeedAt(dataDir, path string) error {
	seed, err := TheSeedAt(dataDir, path)
	clear(seed)
	return err
}

// TheSeedAt is the root seed in the file at path, the one in use at dataDir or a
// copy of it. ErrNoRootSeed is that there is none, ErrTheSeedIsDamaged that it
// never opens, and ErrTheHardwareRefusesTheSeed what it says; any other error is that it does not open now. Nothing is changed.
// The caller has KeepTheGateKey, and clears the seed.
//
// That it opens does not show that it is anybody's root seed. A file with no
// envelope, as a seed was stored before there was one, opens whatever it holds, and
// has an envelope from its next use on (LoadRootSeed). The caller compares it.
func TheSeedAt(dataDir, path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %w", ErrNoRootSeed, err)
	}
	if err != nil {
		return nil, err
	}
	var env seedEnvelope
	if json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "" {
		// The seed itself, as it was stored before there was an envelope.
		if len(raw) < 32 || isWhatDamageLeaves(raw) {
			return nil, ErrTheSeedIsDamaged
		}
		return raw, nil
	}
	if env.V > theNewestEnvelope {
		return nil, fmt.Errorf("%w: its envelope is of version %d", errAnotherVersionStoredIt, env.V)
	}
	if _, err := base64.StdEncoding.DecodeString(env.Blob); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTheSeedIsDamaged, err)
	}
	sealer, _, err := theGateForThisSeed(dataDir)
	switch {
	case err != nil:
		return nil, err
	case env.Gate != "" && !gateSchemeOf(env):
		return nil, errGateUnknown(env)
	case env.Gate != "" && sealer == nil:
		return nil, ErrIdentityLocked
	}
	if _, err := underTheWrapOf(env); err != nil {
		switch w := platformSeedWrapper(); {
		case w == nil:
			return nil, err // it may be there later, as on a phone whose front end has not given it yet
		case !wrapperOpensScheme(w, env.Wrap):
			return nil, fmt.Errorf("%w: %w", errAnotherVersionStoredIt, err)
		}
		if theHardwareRefusedJustNow(env.Blob) || theHardwareRefuses(dataDir, env.Key, func() bool { _, err := underTheWrapOf(env); return err == nil }) {
			theHardwareRefusedAt.Store(env.Blob, time.Now())
			return nil, fmt.Errorf("%w: %w", ErrTheHardwareRefusesTheSeed, err)
		}
		return nil, err
	}
	var open func([]byte) ([]byte, error)
	if sealer != nil {
		open = sealer.Open
	}
	seed, err := theSeedIn(env, open)
	if err != nil {
		if env.Gate != "" && gateKeyIsChanging(dataDir) {
			return nil, err // it may be under the key that comes
		}
		return nil, fmt.Errorf("%w: %w", ErrTheSeedIsDamaged, err)
	}
	if len(seed) < 32 {
		return nil, ErrTheSeedIsDamaged
	}
	return seed, nil
}

// theHardwareRefusedAt is when this hardware last refused what a seed's envelope holds,
// after every try. A put-back asks for the same few seeds many times, and for a minute
// one more try, just made, is enough.
var theHardwareRefusedAt sync.Map

func theHardwareRefusedJustNow(blob string) bool {
	at, was := theHardwareRefusedAt.Load(blob)
	return was && time.Since(at.(time.Time)) < time.Minute
}

// errAnotherVersionStoredIt is that this build does not know how the root seed is
// wrapped. That is no damage, and says what opens it.
var errAnotherVersionStoredIt = errors.New("another version of this Identity Agent stored this root seed, and opens it: start that version")

// theNewestEnvelope is the newest version of a stored seed's envelope that this
// build writes and reads.
const theNewestEnvelope = 2

// isWhatDamageLeaves is whether raw, which is no envelope, is nothing but zeros, as a
// disk gives a file whose content it never wrote, or the beginning of an envelope. No
// root seed is either.
func isWhatDamageLeaves(raw []byte) bool {
	inside, isOne := bytes.CutPrefix(raw, []byte("{"))
	return len(bytes.Trim(raw, "\x00")) == 0 || isOne && bytes.HasPrefix(bytes.TrimSpace(inside), []byte(`"v":`))
}

// reSealAKeptSeed moves one copy of a root seed. The seed in use is neither read
// nor written. A copy that will not open again is left as it is: it could not be
// put to use before the change either, and a change that has begun has to end.
// Hardware that does not open it just now is an error, as for a held key.
func reSealAKeptSeed(path, dataDir string, open, seal func([]byte) ([]byte, error), write func(string, []byte) error) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read a kept root seed: %w. Let this Identity Agent read that file or folder, and change the secret again", err)
	}
	var env seedEnvelope
	if json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "" {
		log.Printf("[secureenclave] a kept root seed has no envelope, and is left as it is")
		return nil
	}
	if _, err := underTheWrapOf(env); err != nil {
		if theHardwareRefuses(dataDir, env.Key, func() bool { _, err := underTheWrapOf(env); return err == nil }) {
			log.Printf("[secureenclave] ERROR: this device's hardware works and does not open a kept root seed, which is left as it is: %v", err)
			return nil
		}
		return fmt.Errorf("a kept root seed cannot be opened to re-seal it: %w", err)
	}
	seed, err := theSeedIn(env, open)
	if err != nil {
		log.Printf("[secureenclave] ERROR: a kept root seed does not open under this identity's gate key, and is left as it is: %v", err)
		return nil
	}
	defer clear(seed)
	// Under the profile's own hardware key, or the one this copy was under.
	sealed, err := theEnvelopeOfASeed(dataDir, seed, platformSeedWrapper(), !isDevBuild(), env.Holder, seal, &env)
	if err != nil {
		return fmt.Errorf("seal a kept root seed again: %w", err)
	}
	if raw, err = json.Marshal(sealed); err != nil {
		return err
	}
	return write(path, raw)
}
