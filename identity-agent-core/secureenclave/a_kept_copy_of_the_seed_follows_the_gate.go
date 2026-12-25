package secureenclave

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
)

// RegisterACopyOfTheRootSeed tells this package that the files rel matches (as
// RegisterGateSealedKeyFile's rel) are each a copy of the root seed's own file,
// so that a change of the gate key (the identity secret) seals each again, in its
// own place: under the key that goes, a copy put back would not open.
func RegisterACopyOfTheRootSeed(rel string) {
	registerGateKeyFile(rel, gateKeyFile{what: "kept root seed", seed: true})
}

// TheSeedKeptAtIsTheOneStored is whether the copy of a root seed's file at path
// holds the seed that is stored at dataDir. Each sealing of one seed differs, so
// the files need not be the same.
func TheSeedKeptAtIsTheOneStored(dataDir, path string) bool {
	defer KeepTheGateKey(dataDir)() // both files, and the key that opens them, as they are together
	kept, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	stored, err := os.ReadFile(rootSeedPath(dataDir))
	if err != nil {
		return false
	}
	if bytes.Equal(kept, stored) {
		return true
	}
	sealer, _, err := theGateForThisSeed(dataDir)
	if err != nil {
		return false
	}
	seedOf := func(raw []byte) []byte {
		var env seedEnvelope
		if json.Unmarshal(raw, &env) != nil || env.V < 1 || env.Wrap == "" || env.Gate != "" && sealer == nil {
			return nil
		}
		var open func([]byte) ([]byte, error)
		if sealer != nil {
			open = sealer.Open
		}
		seed, err := theSeedIn(env, open)
		if err != nil {
			return nil
		}
		return seed
	}
	one, other := seedOf(kept), seedOf(stored)
	defer clear(one)
	defer clear(other)
	return len(one) > 0 && subtle.ConstantTimeCompare(one, other) == 1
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
		return fmt.Errorf("read a kept root seed: %w", err)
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
