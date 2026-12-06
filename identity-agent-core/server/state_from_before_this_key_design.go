package server

import (
	"fmt"
	"strings"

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
		found = append(found, store.EarlierSchemeFiles(s.DataDir)...)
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
