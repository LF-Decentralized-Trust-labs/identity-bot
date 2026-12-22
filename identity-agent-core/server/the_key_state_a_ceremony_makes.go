package server

import (
	"encoding/json"
	"fmt"
	"identity-agent-core/drivers"
	"strings"
)

// The key state an organisation's rotation by its owners puts in force
// (ADR-087 Amendment 6). The machine signs the organisation's daily work and
// nothing else; the owners, to their threshold, rotate.
//
//   - k is the machine's key, where one is listed, then one key per owner in
//     the order the event names the owners by their seals.
//   - kt gives the machine's key "1" and every owner's key "0". Where no
//     machine key is listed (the identity is handed to its owners) it is a
//     count of the owners' threshold over their keys, or, where an owner is
//     carried forward, "1/T" for each owner who takes part and "0" for each
//     owner carried.
//   - n is each owner's pair (classical, then post-quantum) and nothing else:
//     the machine has no next key. Its next key is whatever key the owners list.
//   - nt is over the owners only, one group per owner, so an owner who reveals
//     both of their own keys counts once.
//
// An owner who takes part reveals the key they committed to and lists their
// new pair. An owner who is named and does not take part (the threshold is met
// without them) keeps exactly the control they had: their key in force is
// listed again at weight "0" and their pair, unrevealed, is carried forward
// unchanged. This is KERI's partial rotation, and the absent owner can still
// rotate with that pair later.
//
// A carried owner's key never counts toward any threshold. It is listed at
// weight "0" in every shape, the hand-over included, so it adds nothing to kt.
// It is a key already in force, never the one its owner committed to next, so
// it cannot meet the next rotation's nt either: KERI counts a prior next digest
// only when a signing key matches it (keripy's Kever.exposeds, used by
// Kever.valSigsWigsDel to satisfy the prior nt). Only the carried pair, which
// its owner alone holds, can.

// anOwnersPlace is one owner in the key state a rotation makes.
type anOwnersPlace struct {
	// AID is the owner identity the event names by an owner seal.
	AID string
	// Key is the key listed for this owner: the one they reveal, the one in
	// force where they do not take part, or an incoming owner's key.
	Key string
	// Next is this owner's pair of next-key digests, classical first.
	Next []string
	// Carried is true for an owner named before the rotation who does not
	// take part: Key is their key in force and Next their unrevealed pair,
	// both exactly as the log lists them.
	Carried bool
}

// theOwnersKeyState is what an owners' rotation of the organisation lists.
type theOwnersKeyState struct {
	// MachineKey is the key of the machine that goes on signing daily work,
	// or "" where the identity is handed to its owners.
	MachineKey string
	// Owners are every owner the identity has after the rotation, in the order
	// the event names them.
	Owners []anOwnersPlace
	// Threshold is how many of the owners must act in the next rotation (and,
	// once handed over, sign).
	Threshold int
}

// rotation is the key state as an event's fields: keys, signing threshold,
// next digests, next threshold and the owner seals.
func (ks theOwnersKeyState) rotation() (keys []string, kt json.RawMessage, next []string, nt json.RawMessage, anchors []json.RawMessage, err error) {
	n := len(ks.Owners)
	if n == 0 {
		return nil, nil, nil, nil, nil, fmt.Errorf("an organisation's rotation names at least one owner")
	}
	if ks.Threshold < 1 || ks.Threshold > n {
		return nil, nil, nil, nil, nil, fmt.Errorf("a threshold of %d cannot be met by %d owners", ks.Threshold, n)
	}
	seen := map[string]bool{}
	groups := make([][]string, 0, n)
	if ks.MachineKey != "" {
		keys = append(keys, ks.MachineKey)
	}
	for _, o := range ks.Owners {
		if o.AID == "" || o.Key == "" || len(o.Next) == 0 {
			return nil, nil, nil, nil, nil, fmt.Errorf("an owner is listed without an identifier, a key or a next key")
		}
		if seen[o.AID] {
			return nil, nil, nil, nil, nil, fmt.Errorf("%s is named as an owner twice", o.AID)
		}
		seen[o.AID] = true
		if o.Key == ks.MachineKey {
			return nil, nil, nil, nil, nil, fmt.Errorf("%s is listed with the machine's key", o.AID)
		}
		seal, serr := drivers.OwnerSeal(o.AID)
		if serr != nil {
			return nil, nil, nil, nil, nil, serr
		}
		anchors = append(anchors, seal)
		keys = append(keys, o.Key)
		next = append(next, o.Next...)
		groups = append(groups, o.Next)
	}
	carried := 0
	for _, o := range ks.Owners {
		if o.Carried {
			carried++
		}
	}
	switch {
	case ks.MachineKey == "" && carried == 0:
		kt = countThreshold(ks.Threshold)
	case ks.MachineKey == "":
		if n-carried < ks.Threshold {
			return nil, nil, nil, nil, nil, fmt.Errorf("%d owners take part and the identity is handed to them "+
				"at a threshold of %d: they could not sign", n-carried, ks.Threshold)
		}
		share := `"1"`
		if ks.Threshold > 1 {
			share = fmt.Sprintf(`"1/%d"`, ks.Threshold)
		}
		weights := make([]string, 0, n)
		for _, o := range ks.Owners {
			if o.Carried {
				weights = append(weights, `"0"`)
			} else {
				weights = append(weights, share)
			}
		}
		kt = json.RawMessage("[" + strings.Join(weights, ",") + "]")
	default:
		weights := make([]string, 0, len(keys))
		weights = append(weights, `"1"`)
		for range ks.Owners {
			weights = append(weights, `"0"`)
		}
		kt = json.RawMessage("[" + strings.Join(weights, ",") + "]")
	}
	return keys, kt, next, weightedNext(ks.Threshold, groups), anchors, nil
}
