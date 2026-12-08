// Package signingkey decides what "the identity's signing key" means, in one
// place. It imports no network and no storage, so the key math and every
// reader of a key log can use it: relayproto, which a service provider imports
// alone, and the core through drivers.TheSigningKey.
package signingkey

import (
	"encoding/json"
	"fmt"

	keri "github.com/grapeid/keri-go"
)

// A service and an Identity Agent read the same key from the same log.
//
// A key log puts a key state in force: a list of keys and a signing threshold
// over them (kt). An identity with one key has one signing key. An identity
// with several is judged by its threshold, as KERI judges it: a signature
// speaks for the identity when the keys that made it meet kt. Many callers
// verify what an identity signs against a single key (a login, a received
// message, an address record), so they need to know whether one key can stand
// for the identity, and which.
//
// One key stands for the identity when its signature alone meets the
// threshold, and the other keys together do not. Both halves are asked of
// keri-go's own threshold check (keri.SatisfiesThreshold), so this agrees with
// the log verifier on what every threshold means, weighted ones included:
//
//   - k ["A"], kt "1": A.
//   - k [machine, owner], kt ["1","0"]: the machine. The owner's key carries no
//     weight, so the owner's signature alone is not the identity's, and nothing
//     without the machine meets the threshold.
//   - k [A, B], kt "1" or ["1","1"]: none. Either key alone meets it, so a
//     caller checking one of them would refuse what the other signed, and
//     choosing one would be a guess.
//   - k [A, B], kt "2" or ["1/2","1/2"]: none. Neither alone meets it, so
//     taking one as the identity's would let that member sign for both.
//
// A caller that needs one key refuses the identity when there is none, and the
// error says why. A later key state, with several owners carrying weight, is
// judged by this same code.

// TheSigningKey is the one key whose signature alone meets the signing
// threshold and without which the other keys do not. The error says why there
// is none.
func TheSigningKey(keys []string, kt json.RawMessage) (string, error) {
	switch {
	case len(keys) == 0:
		return "", fmt.Errorf("the key state names no key")
	case len(keys) == 1 && len(kt) == 0:
		// A key state read without its threshold (an unparsed or partial log)
		// with one key: the one key is the only key that could have signed.
		return keys[0], nil
	case len(kt) == 0:
		return "", fmt.Errorf("the key state names %d keys and no signing threshold", len(keys))
	}
	found := -1
	for i := range keys {
		alone, err := keri.SatisfiesThreshold(kt, []int{i})
		if err != nil {
			return "", fmt.Errorf("the signing threshold %s cannot be read: %w", kt, err)
		}
		if !alone {
			continue
		}
		if found >= 0 {
			return "", fmt.Errorf("keys %d and %d each meet the signing threshold %s alone, "+
				"so no one key is the identity's", found, i, kt)
		}
		found = i
	}
	if found < 0 {
		return "", fmt.Errorf("no one of the %d keys meets the signing threshold %s alone, "+
			"so no one key signs for the identity", len(keys), kt)
	}
	others := make([]int, 0, len(keys)-1)
	for i := range keys {
		if i != found {
			others = append(others, i)
		}
	}
	if len(others) > 0 {
		without, err := keri.SatisfiesThreshold(kt, others)
		if err != nil {
			return "", fmt.Errorf("the signing threshold %s cannot be read: %w", kt, err)
		}
		if without {
			return "", fmt.Errorf("the other keys meet the signing threshold %s without key %d, "+
				"so key %d alone is not the identity's", kt, found, found)
		}
	}
	return keys[found], nil
}
