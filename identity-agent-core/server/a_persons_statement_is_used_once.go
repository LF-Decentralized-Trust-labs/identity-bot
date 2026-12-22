package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"identity-agent-core/agentmessage"
	"identity-agent-core/atomicfile"
	"identity-agent-core/authorisation"
)

// A person's signed statement works once (an_app_speaks_for_a_person_who_signed.go).
// What has been used is kept in a file beside the other records, for as long as
// a statement could still be fresh, so a restart does not make a statement
// that was used usable again: the cache of requests a machine signed
// (rememberSignature) is in memory only, and a statement is fresh for minutes.

// statementsUsedFor is how long a used statement is remembered: from its use,
// past the last moment it could be fresh (signed up to authorisation.Skew in the
// future, accepted until Skew after that), with a margin.
const statementsUsedFor = 3 * authorisation.Skew

var statementsUsedLock sync.Mutex

func (s *CoreServer) statementsUsedPath() string {
	return filepath.Join(s.DataDir, "person_statements_used.json")
}

// statementUse names a statement in the record of used ones: the SHA-256 of
// the bytes the person signed. A statement is known by what was signed and
// never by its signature, so it is one statement however its signature is
// written.
func statementUse(st agentmessage.PersonStatement) string {
	h := sha256.Sum256(st.Bytes())
	return hex.EncodeToString(h[:])
}

// rememberPersonStatement records the statement as used and reports whether it
// already was. An error means it could not be kept, which is not an answer:
// the statement is then refused rather than risked.
//
// signature is the text the statement came with. A record written before
// statements were known by what was signed names one by that text, so a
// statement found under it is used too. That holds for the same text only: such
// a record cannot know the statement under another. Nothing is written under
// it, and it is gone once the statements in it can no longer be fresh.
func (s *CoreServer) rememberPersonStatement(st agentmessage.PersonStatement, signature string, now time.Time) (alreadyUsed bool, err error) {
	use := statementUse(st)
	statementsUsedLock.Lock()
	defer statementsUsedLock.Unlock()
	used := map[string]time.Time{}
	raw, rerr := os.ReadFile(s.statementsUsedPath())
	switch {
	case os.IsNotExist(rerr):
	case rerr != nil:
		return false, fmt.Errorf("the statements already used could not be read: %w", rerr)
	default:
		if err := json.Unmarshal(raw, &used); err != nil {
			return false, fmt.Errorf("the statements already used are not readable: %w", err)
		}
		if used == nil {
			return false, errors.New("the statements already used are not readable: the file holds none")
		}
	}
	for sig, at := range used {
		if now.Sub(at) > statementsUsedFor {
			delete(used, sig)
		}
	}
	if _, seen := used[use]; seen {
		return true, nil
	}
	if _, seen := used[signature]; seen && signature != "" {
		return true, nil
	}
	used[use] = now
	out, err := json.Marshal(used)
	if err != nil {
		return false, err
	}
	if err := os.MkdirAll(s.DataDir, 0o700); err != nil {
		return false, err
	}
	if err := atomicfile.Write(s.statementsUsedPath(), out, 0o600); err != nil {
		return false, fmt.Errorf("the statement could not be marked used: %w", err)
	}
	return false, nil
}
