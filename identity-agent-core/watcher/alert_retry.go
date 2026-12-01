package watcher

import (
	"context"
	"errors"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// A refused write to the alert store is tried again only while the database is
// busy or locked: this check is refused whatever happens, but the open alert is
// what holds the identifier at its next check, so the write is worth waiting
// for. alertWriteBudget is how long a refused write is tried again, counted
// from the first refusal. It does not bound an attempt: the store's own busy
// timeout does. With a store that waits five seconds before refusing, a check
// whose alert cannot be written ends after about ten seconds, and never later
// than two busy timeouts and the budget.
const (
	alertWriteBudget   = 2 * time.Second
	alertWriteRetry    = 10 * time.Millisecond
	alertWriteMaxRetry = 100 * time.Millisecond
)

type duplicityAlertContextInserter interface {
	InsertDuplicityAlertContext(context.Context, DuplicityAlert) (int64, error)
}

func (s *Service) insertDuplicityAlert(ctx context.Context, alert DuplicityAlert) (int64, error) {
	if store, ok := s.Store.(duplicityAlertContextInserter); ok {
		return store.InsertDuplicityAlertContext(ctx, alert)
	}
	return s.Store.InsertDuplicityAlert(alert)
}

// isBusyOrLocked reports whether err is SQLite's SQLITE_BUSY or SQLITE_LOCKED,
// in any of their extended forms: by the driver's own error code, or by the
// message for a store that wraps the driver's error in text.
func isBusyOrLocked(err error) bool {
	if hasBusyOrLockedCode(err) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked")
}

// hasBusyOrLockedCode reports whether err carries the driver's own code for a
// busy or locked database.
func hasBusyOrLockedCode(err error) bool {
	var e *sqlite.Error
	if errors.As(err, &e) {
		switch e.Code() & 0xff {
		case 5, 6: // SQLITE_BUSY, SQLITE_LOCKED
			return true
		}
	}
	return false
}
