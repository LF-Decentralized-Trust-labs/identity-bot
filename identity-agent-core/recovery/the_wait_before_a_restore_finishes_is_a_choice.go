package recovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"identity-agent-core/atomicfile"
)

// Whether a restore on this Identity Agent waits before it may be activated.
//
// The wait is a cancel window of 24 to 72 hours, graded by how well the person
// restoring was authenticated (CancelWindowForBand). Only this Identity Agent,
// the one being restored onto, can cancel during it, so it does not stop
// somebody who holds both the recovery words and an archive, and it makes the
// identity's real owner wait days to get back in. It is therefore off unless
// this Identity Agent's owner turns it on, and then it applies exactly as
// before. Every other check on a restore is unchanged either way.
//
// It is this Identity Agent's own setting, not the restored identity's: a
// backup leaves it out and a restore never writes it (backup.skipReason).

// RestoreWait is whether a restore started on this Identity Agent waits out a
// cancel window before it may be activated.
type RestoreWait struct {
	Wait bool `json:"wait"`
}

const restoreWaitFile = "restore_wait.json"

// LoadRestoreWait reads this Identity Agent's choice. Nothing chosen, or a
// file that cannot be read, is no wait.
func (s *Service) LoadRestoreWait() RestoreWait {
	var w RestoreWait
	body, err := os.ReadFile(filepath.Join(s.DataDir, restoreWaitFile))
	if err != nil || json.Unmarshal(body, &w) != nil {
		return RestoreWait{}
	}
	return w
}

// SaveRestoreWait records the choice. It applies to restores started after it.
func (s *Service) SaveRestoreWait(w RestoreWait) error {
	body, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.DataDir, 0700); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(s.DataDir, restoreWaitFile), body, 0600)
}

// scheduleFrom is when a restore started at started may be activated: at once,
// unless this Identity Agent chose to wait, and then after today's window for
// the measured band. The band is measured and reported either way.
func (s *Service) scheduleFrom(started time.Time) (time.Time, time.Duration, AssuranceBand) {
	completeAfter, window, band, _ := s.CancelGate.Schedule(started)
	if !s.LoadRestoreWait().Wait {
		return started, 0, band
	}
	return completeAfter, window, band
}

// withWhenItCanFinish is the session of rec, in the state sess gives it, with
// whether it may be activated now, read on this Identity Agent's clock, so a
// client can say "you can finish now" or "you can finish after" its
// CompleteAfter. One that is being put back cannot be finished, nor one that
// has not finished its import and holds no archive to import.
func (s *Service) withWhenItCanFinish(rec *sessionRecord, sess Session) Session {
	switch {
	case sess.State == SessionActivated, sess.State == SessionFailed, sess.State == SessionCancelled,
		sess.PuttingBack != "", sess.Stage == "" && len(rec.Archive) == 0:
		sess.CanFinishNow = false
	default:
		sess.CanFinishNow = s.CancelGate.Remaining(parseTime(sess.CompleteAfter)) == 0
	}
	return sess
}
