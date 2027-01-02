package server

import (
	"fmt"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/permission"
)

// The watcher findings that reach the Activity list. Each is a decision the
// person has to be able to see later, so each is written to the signed log
// when it happens, not only broadcast to whoever is connected at the time.
// Routine findings (first seen, matched what was kept) are not written: they
// would bury these.
//
// One row is written per finding: the same finding about the same contact,
// met again on a later check, adds no second row. The reason names the
// contested place, never how far the log shown goes on past it, so a fork adds no
// further row as the log grows, and a finding at another place is a new one.
//
// The row's capability id is "watcher." plus the event's name.
var watcherFindingsKept = map[string]string{
	"kel_duplicity_detected": "error",     // a fork was proven: a contact's, which was refused, or one a witness holds of a log kept here
	"kel_watcher_flagged":    "denied",    // a watcher's answer did not hold up and was set aside
	"kel_l3_escalation":      "escalated", // a watcher the person trusts disagrees; nothing is proved, nothing refused
	// a witness holds a rotation of a log kept here that this device did not
	// make: somebody else holds the identity's next keys
	"kel_recovery_rotation_found": "error",
	"kel_recovered_log_taken_up":  "ok", // that rotated log was taken up here
}

// A contact decides how many places its log forks at, and how long the log is
// that a watcher disagrees with. At most maxRowsOfOneFinding rows of each of
// these two findings are written about one contact in findingRowsWithin.
const (
	maxRowsOfOneFinding = 20
	findingRowsWithin   = 30 * 24 * time.Hour
)

// recordWatcherFinding writes one Activity row for a watcher finding. The
// contact is the row's correlation id, so every finding about one contact
// is found together. No digest, key or signed event goes in the row: the
// reason names the finding and, for a flagged watcher, how its answer failed.
func (s *CoreServer) recordWatcherFinding(eventType string, payload map[string]interface{}) {
	status, kept := watcherFindingsKept[eventType]
	if !kept || s.ActivityLog == nil {
		return
	}
	aid, _ := payload["aid"].(string)
	var why string
	switch eventType {
	case "kel_watcher_flagged":
		w, _ := payload["watcher"].(string)
		r, _ := payload["why"].(string)
		why = fmt.Sprintf("watcher %s was set aside: %s", w, r)
	default:
		why, _ = payload["reason"].(string)
	}
	place, ok := payload["place"].(int)
	if !ok {
		place, ok = payload["seq"].(int)
	}
	if ok {
		why = fmt.Sprintf("%s (event %d)", why, place)
	}
	why = clampWhy(why)
	capability := "watcher." + eventType
	if seen, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{
		CapabilityID: capability, CorrelationID: aid, Reason: why, Limit: 1}); err == nil && len(seen) > 0 {
		return
	}
	if eventType == "kel_l3_escalation" || eventType == "kel_duplicity_detected" {
		if lately, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{
			CapabilityID: capability, CorrelationID: aid, Limit: maxRowsOfOneFinding,
			Since: time.Now().Add(-findingRowsWithin).UTC().Format(time.RFC3339Nano)}); err == nil && len(lately) >= maxRowsOfOneFinding {
			return
		}
	}
	s.ActivityLog.RecordGovernanceEvent(permission.CallerContext{
		CorrelationID: aid, Transport: "watcher", Reason: why,
	}, capability, status)
}
