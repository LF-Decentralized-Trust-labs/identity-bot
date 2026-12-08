package drivers

import (
	"encoding/json"
	"fmt"
	"strings"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/relayproto/signingkey"

	"identity-agent-core/iacrypto"
)

// TheSigningKey is the one key whose signature alone meets the signing
// threshold and without which the other keys do not. The error says why there
// is none. What that means, with its cases, is written once, at
// signingkey.TheSigningKey, which a service provider uses too. That package
// reaches no network and no storage, so neither does this one through it.
func TheSigningKey(keys []string, kt json.RawMessage) (string, error) {
	return signingkey.TheSigningKey(keys, kt)
}

// SigningKeyOfEvent is TheSigningKey of a parsed establishment event: its keys
// (k) and its signing threshold (kt) as they were written. A caller reading a
// log in parsed form names the identity's key this way and no other.
func SigningKeyOfEvent(ev map[string]interface{}) (string, error) {
	var keys []string
	switch k := ev["k"].(type) {
	case []string:
		keys = k
	case []interface{}:
		for _, v := range k {
			s, ok := v.(string)
			if !ok {
				return "", fmt.Errorf("the event's keys are not all text")
			}
			keys = append(keys, s)
		}
	}
	var kt json.RawMessage
	if v, ok := ev["kt"]; ok && v != nil {
		kt, _ = json.Marshal(v)
	}
	return TheSigningKey(keys, kt)
}

// SigningKeyOfRaw is TheRecordedKey of an establishment event read from the
// bytes it was published as: its keys (k) and signing threshold (kt). It is
// what this core stores or serves as "the identity's key", and it is empty
// where no one key signs for the identity, as after its keys were handed to
// its owners: such a record then names no key rather than the first one.
func SigningKeyOfRaw(raw []byte) string {
	var ev struct {
		K []string `json:"k"`
	}
	var fields map[string]interface{}
	if json.Unmarshal(raw, &ev) != nil || json.Unmarshal(raw, &fields) != nil {
		return ""
	}
	kt, _ := signingThresholdOf(raw)
	owners, _, err := OwnerSetFromEvent(fields)
	return TheRecordedKey(ev.K, kt, err != nil || len(owners) > 0)
}

// TheRecordedKey is the key an identity's record names: TheSigningKey where
// one key signs for it, and otherwise, for an identity at stage two (ADR-061
// section 6), its classical key. A stage-two identity's keys are one classical
// key and its post-quantum keys, one controller's, and its threshold needs
// every one of them: no key signs for it alone, and the record names the
// classical key, beside which each check of what it signs asks for the
// post-quantum signature too.
//
// namesOwners is whether the establishment event that put keys in force
// names owners by owner seals. Such a key state is several owners' keys,
// one of them possibly at stage two with its post-quantum key in its place,
// never one controller's: where no one key signs for it, as after its keys
// were handed to its owners, it records none (""), whatever the keys look
// like. So does any other key state that no one key signs for.
func TheRecordedKey(keys []string, kt json.RawMessage, namesOwners bool) string {
	if key, err := TheSigningKey(keys, kt); err == nil {
		return key
	}
	if namesOwners {
		return ""
	}
	classical, all, postQuantum := -1, make([]int, len(keys)), []int{}
	for i, k := range keys {
		all[i] = i
		if strings.HasPrefix(k, iacrypto.CESRMLDSA65Verkey) {
			postQuantum = append(postQuantum, i)
			continue
		}
		if classical >= 0 {
			return ""
		}
		classical = i
	}
	if classical < 0 || len(postQuantum) == 0 {
		return ""
	}
	if met, err := keri.SatisfiesThreshold(kt, all); err != nil || !met {
		return ""
	}
	if met, err := keri.SatisfiesThreshold(kt, postQuantum); err != nil || met {
		return ""
	}
	return keys[classical]
}

// SigningKey is TheSigningKey of the key state this log put in force, for the
// caller that verifies the identity's signatures against one key. It refuses a
// log that is not verified, so a caller cannot take a key from a log nobody
// was shown to have authorised.
func (r *DriverValidateKELResponse) SigningKey() (string, error) {
	if r == nil || !r.KelVerified {
		return "", fmt.Errorf("the key log is not verified")
	}
	return TheSigningKey(r.CurrentKeys, r.SigningThreshold)
}

// signingThresholdOf is an establishment event's kt, read from its own bytes.
func signingThresholdOf(raw []byte) (json.RawMessage, error) {
	var ev struct {
		Kt json.RawMessage `json:"kt"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil || len(ev.Kt) == 0 {
		return nil, fmt.Errorf("the establishment event carries no signing threshold")
	}
	return ev.Kt, nil
}

// hasASignature is whether an event's signature list holds any signature.
func hasASignature(sigs []string) bool {
	for _, s := range sigs {
		if s != "" {
			return true
		}
	}
	return false
}

// OneSignatureEach is the Signatures of a log whose events each carry at most
// one signature (an empty one for an event that carries none), as a single-key
// identity's log and the wire forms that keep one signature per event hold it.
func OneSignatureEach(sigs []string) [][]string {
	out := make([][]string, len(sigs))
	for i, s := range sigs {
		if s != "" {
			out[i] = []string{s}
		}
	}
	return out
}
