package watcher

import "time"

// Store persists watcher observations and alerts.
type Store interface {
	RecordFirstSeen(rec FirstSeenRecord) error
	// The reads of what this watcher has seen and what it has caught are
	// unexported on purpose: only this package can call them, and it calls them
	// from the opt-out check (Service.Disclosable, DisclosableAll and
	// DisclosableAlerts) and from its own verification. Another package cannot
	// read a first-seen record or a duplicity alert without the check.
	getFirstSeen(aid string, seq int) (*FirstSeenRecord, error)
	listFirstSeen(aid string) ([]FirstSeenRecord, error)
	// getSeenLog and saveSeenLog are the signed log last accepted for an
	// identity (messages in order; nil when none is kept).
	getSeenLog(aid string) ([][]byte, error)
	saveSeenLog(aid string, messages [][]byte, seq int, at time.Time) error
	InsertDuplicityAlert(alert DuplicityAlert) (int64, error)
	listDuplicityAlerts(aid string) ([]DuplicityAlert, error)
	// getAlert, listAllAlerts and getContactCheck are unexported for the same
	// reason as the reads above.
	getAlert(id int64) (*DuplicityAlert, error)
	listAllAlerts() ([]DuplicityAlert, error)
	// giveAlertProof adds evidence to an open alert that has none, or answers
	// errAlertChanged where there is no such alert any more.
	giveAlertProof(id int64, evidence string) error
	AcknowledgeAlert(id int64, at time.Time) error
	ResolveAlert(id int64, note string, at time.Time) error
	SaveContactCheck(c ContactCheck) error
	getContactCheck(aid string) (*ContactCheck, error)
	listContactChecks() ([]ContactCheck, error)
	IsOptedOut(aid string) (bool, error)
	SetOptOut(aid string, optedOut bool) error
	GetConfig(key string) (string, error)
	SetConfig(key, value string) error
	PruneIntermediate(aid string, keepSeqs []int) error
	PruneStale(before time.Time) (int, error)
}
