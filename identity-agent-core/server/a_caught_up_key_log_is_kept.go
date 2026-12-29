package server

import (
	"errors"
	"log"

	"identity-agent-core/store"
)

// keepCaughtUpKeyLog saves an issuer's key log that was caught up from its
// witnesses to the contact record, so the next check starts from it and this
// agent's own view of the issuer is no longer stale. It is forward-only, and
// the rule is the store's, not a copy of it: SaveContactKEL refuses a log that
// forks from, or does not carry on from, the verified one held
// (store.ErrLogDoesNotExtend), and the held record is left as it was. That
// rule also takes a recovery, which can leave the log as long as the one held or
// shorter (store.ALogMovesForward), so nothing here judges by length. This
// function adds only that the new log must verify end to end by itself and must
// differ from the one held, and saves nothing for an issuer that is not a held
// contact. Reports whether the record was replaced.
func (s *CoreServer) keepCaughtUpKeyLog(caughtUp checkedKeyLog) bool {
	held, err := s.DataStore.GetContactKEL(caughtUp.aid)
	if err != nil || held == nil || !held.KelVerified || !caughtUp.verified {
		return false
	}
	if theSameLog(held.KEL, caughtUp.records) {
		return false
	}
	if err := s.keepCheckedKeyLog(caughtUp); err != nil {
		if !errors.Is(err, store.ErrLogDoesNotExtend) {
			log.Printf("[verify] could not keep the caught-up key log for %s: %v", caughtUp.aid, err)
		}
		return false
	}
	return true
}

// theSameLog is whether a and b are one log, event for event: each carries the
// other on, which only the same events do.
func theSameLog(a, b []map[string]interface{}) bool {
	return len(a) == len(b) && store.ALogMovesForward(a, b) == nil && store.ALogMovesForward(b, a) == nil
}
