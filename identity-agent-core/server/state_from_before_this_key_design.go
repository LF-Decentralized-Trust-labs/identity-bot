package server

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"identity-agent-core/asset"
	"identity-agent-core/store"
)

// An Identity Agent that holds state from before the key design it runs now
// does not start (ADR-089 Amendment 1, decision 14).
//
// This build reads no key made at an index of the earlier tree but the
// identity's own and a sign-in made before sign-ins moved to the contract. Left
// to start, such an Identity Agent would half work: a contact it could not
// sign to, an asset taken for one whose key is held elsewhere, a relay address
// changed without a word, every audit row written unsigned, every restore key
// refused. So it says once, at the start, what it holds and what to do, and
// serves nothing.

// stateFromBeforeThisKeyDesign is the refusal of an Identity Agent whose data
// holds state made before this key design, or nil where it holds none.
func (s *CoreServer) stateFromBeforeThisKeyDesign() error {
	var found []string
	if s.DataStore != nil {
		rows, err := s.DataStore.EarlierSchemeRows()
		if err != nil {
			return fmt.Errorf("whether this Identity Agent holds state from before its key design could not be read: %w", err)
		}
		found = append(found, rows...)
	}
	if s.DataDir != "" {
		if n := asset.EarlierSchemeAssets(s.DataDir); n > 0 {
			found = append(found, fmt.Sprintf("assets whose key was made at an index (%d)", n))
		}
		for _, kind := range []relayKind{privateRelay, publicRelay} {
			if rec, ok, err := loadRelayEnrollment(s.DataDir, kind.record); err == nil && ok && rec.Scheme != 1 {
				found = append(found, fmt.Sprintf("a %s URL relay enrolment made at an index", kind.mode))
			}
		}
		var w witnessKeyRecord
		if readRecordFile(s.witnessKeyPath(), &w) && w.AID != "" && w.Scheme != 1 {
			found = append(found, "a witnessing key made at an index")
		}
		if rec, ok, err := readInvocationSignerRecord(s.DataDir); err == nil && ok && rec.Scheme != 1 {
			found = append(found, "a log signer made at an index")
		}
	}
	if len(found) == 0 {
		return nil
	}
	return fmt.Errorf("%w: this Identity Agent's data (%s) was made before the key design this build runs "+
		"(ADR-089 Amendment 1), and holds %s, which this build does not read. It is not started, "+
		"rather than started to fail at each of them. Found it again with new data: a person's device "+
		"from its recovery words, which make the same identity again, and a machine by its owner. What "+
		"the earlier data holds (contacts' identifiers, assets, URL relay addresses, owner identities) "+
		"is not carried over",
		store.ErrStateFromBeforeThisKeyDesign, s.DataDir, strings.Join(found, ", "))
}

// readRecordFile reads a JSON record into v, and says whether it could.
func readRecordFile(path string, v any) bool {
	raw, err := os.ReadFile(path)
	return err == nil && json.Unmarshal(raw, v) == nil
}
