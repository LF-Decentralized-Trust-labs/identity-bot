package recovery

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"identity-agent-core/atomicfile"
)

// A recovery session has to survive being waited out.
//
// Recovery imposes a cancel window — a day at minimum, two by default — before
// it can complete. That window exists so somebody who did not start the
// recovery has time to stop it. Sessions were held in a map in memory, so any
// restart of the agent lost them: a session could not outlive the wait it was
// required to sit out, and over two days a restart is the expected case rather
// than the exception. The feature could not complete by construction.
//
// What is written down, and what is deliberately not:
//
//   - The session itself — identifiers, timestamps, state. Not secret.
//   - The archive, which is ciphertext this agent cannot open without the
//     phrase. Storing it is what makes resuming possible at all.
//   - NOT the recovery phrase. It arrived once, it opens everything, and
//     writing it to disk for two days to save somebody typing it again would
//     put the identity in the one place the wait is meant to protect.
//   - NOT the decrypted payload, for the same reason: it is the identity in
//     the clear.
//
// So the phrase is supplied again at the end. That is not a gap in the design;
// after a two-day wait it re-proves the person completing the recovery is the
// one who started it, which is the question the wait exists to ask.
type persistedSession struct {
	Session Session `json:"session"`
	// ArchiveB64 is the sealed archive, exactly as it arrived.
	ArchiveB64 string `json:"archive_b64,omitempty"`
	// Wrote is what its import wrote that a put-back takes away.
	Wrote *whatTheRestoreWrote `json:"wrote,omitempty"`
	// SeedBefore is a fingerprint of the root seed that was here before it.
	SeedBefore string `json:"seed_before,omitempty"`
	// SeedTaken is that this seed was taken away on purpose since.
	SeedTaken bool   `json:"seed_taken,omitempty"`
	WrittenAt string `json:"written_at"`
}

// sessionsDir is where sessions wait out their window.
func (s *Service) sessionsDir() string {
	return filepath.Join(s.DataDir, "recovery_sessions")
}

// sessionMaxAge bounds how long a session waits before it is forgotten.
//
// Long enough that no legitimate window comes close — the longest is three
// days — and short enough that an abandoned recovery does not leave somebody's
// sealed archive on disk indefinitely.
const sessionMaxAge = 30 * 24 * time.Hour

// partialSuffix marked a session file still being written, before sessions
// were written through atomicfile. Only leftovers from then carry it; the
// sweep still removes them, alongside atomicfile's own temporaries.
const partialSuffix = ".partial"

// acceptableSessionID is the same allowlist reasoning used elsewhere: the id is
// a UUID we minted, it becomes a filename, and the characters that make path
// traversal possible are not in the set.
func acceptableSessionID(id string) error {
	if len(id) != 36 {
		return fmt.Errorf("not a session id")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
			(c >= 'A' && c <= 'F') || c == '-'
		if !ok {
			return fmt.Errorf("not a session id")
		}
	}
	return nil
}

// writeSession records a session so it can be picked up after a restart.
func (s *Service) writeSession(rec *sessionRecord) error {
	if err := acceptableSessionID(rec.Session.ID); err != nil {
		return err
	}
	if err := os.MkdirAll(s.sessionsDir(), 0700); err != nil {
		return err
	}
	p := persistedSession{
		Session:    rec.Session,
		Wrote:      rec.Wrote,
		SeedBefore: rec.SeedBefore,
		SeedTaken:  rec.SeedTaken,
		WrittenAt:  time.Now().UTC().Format(time.RFC3339),
	}
	if len(rec.Archive) > 0 {
		p.ArchiveB64 = base64.StdEncoding.EncodeToString(rec.Archive)
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	// Abandoned sessions are swept whenever one is written, so an always-on
	// agent does not accumulate other people's sealed archives.
	s.ForgetExpiredSessions()
	path := filepath.Join(s.sessionsDir(), rec.Session.ID+".json")
	// Written aside, flushed, and renamed. The rename makes the swap atomic;
	// the flush is what makes it mean anything. Without it a power loss can
	// leave a zero-length file, which for a feature whose entire point is
	// surviving an abrupt stop is the case that matters.
	return atomicfile.Write(path, body, 0600)
}

// forgetSession removes a session that has finished or been abandoned.
func (s *Service) forgetSession(id string) {
	if acceptableSessionID(id) != nil {
		return
	}
	p := filepath.Join(s.sessionsDir(), id+".json")
	// Said out loud when it fails. "The archive is deleted once the recovery
	// completes" is a claim about somebody's sealed identity, and a silent
	// failure leaves it on disk while the claim stands.
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		log.Printf("[recovery] could not remove the archive for session %s, so it is still on disk: %v", id, err)
	}
	os.Remove(p + partialSuffix)
}

// ForgetFailed drops the archive of a recovery that ended badly.
//
// A failure leaves the record in place so somebody can read what happened, but
// there is no reason to keep the ciphertext: the recovery is over, and holding
// somebody's sealed identity for the thirty days an abandoned session gets is
// keeping it for no purpose at all.
func (s *Service) ForgetFailed(id string) {
	s.mu.Lock()
	rec, ok := s.sessions[id]
	if ok {
		rec.Archive = nil
	}
	s.mu.Unlock()
	if ok {
		// Written back WITHOUT the archive rather than deleted, so the failure
		// and its reason survive a restart and somebody can still be told what
		// went wrong.
		_ = s.writeSession(rec)
	}
}

// ForgetExpiredSessions drops sessions that were abandoned.
//
// Called whenever a session is written, rather than only at startup. Expiry
// used to run inside LoadSessions alone, and that runs once in the life of a
// process — so on an always-on agent an abandoned recovery was never cleaned
// and its sealed archive stayed on disk for as long as the agent ran.
func (s *Service) ForgetExpiredSessions() int {
	entries, err := os.ReadDir(s.sessionsDir())
	if err != nil {
		return 0
	}
	dropped := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		// Leftovers from a write that died. Skipped when loading, so they only
		// accumulated.
		if strings.HasSuffix(name, partialSuffix) || atomicfile.IsTemp(name) {
			if info, ierr := e.Info(); ierr == nil && time.Since(info.ModTime()) > time.Hour {
				os.Remove(filepath.Join(s.sessionsDir(), name))
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		body, rerr := os.ReadFile(filepath.Join(s.sessionsDir(), name))
		if rerr != nil {
			continue
		}
		var p persistedSession
		if json.Unmarshal(body, &p) != nil {
			continue
		}
		written, perr := time.Parse(time.RFC3339, p.WrittenAt)
		if perr != nil || time.Since(written) <= sessionMaxAge || mustBeKept(p.Session) {
			continue
		}
		s.mu.Lock()
		delete(s.sessions, p.Session.ID)
		s.mu.Unlock()
		s.Rotation.Forget(p.Session.ID)
		os.Remove(filepath.Join(s.sessionsDir(), name))
		dropped++
	}
	return dropped
}

// LoadSessions brings back the sessions that were waiting when this agent last
// stopped.
//
// Called at startup. A session that cannot be read is dropped rather than
// failing the load: one unreadable file must not take out every other recovery
// in progress.
func (s *Service) LoadSessions() (int, error) {
	entries, err := os.ReadDir(s.sessionsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	loaded := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.sessionsDir(), e.Name())
		body, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		var p persistedSession
		if json.Unmarshal(body, &p) != nil {
			continue
		}
		if acceptableSessionID(p.Session.ID) != nil {
			continue
		}
		if written, perr := time.Parse(time.RFC3339, p.WrittenAt); perr == nil {
			if time.Since(written) > sessionMaxAge && !mustBeKept(p.Session) {
				os.Remove(path)
				continue
			}
		}
		// A session already live in memory is the newer record. Loading over it
		// would replace a rotation that has just been done with the disk copy
		// from before it.
		s.mu.Lock()
		_, live := s.sessions[p.Session.ID]
		s.mu.Unlock()
		if live {
			continue
		}
		rec := &sessionRecord{Session: p.Session, Wrote: p.Wrote, SeedBefore: p.SeedBefore, SeedTaken: p.SeedTaken}
		// One recorded as failed with something of its own to put back is under
		// way.
		if p.Session.State == SessionFailed && s.itsImportIsToBePutBack(rec) {
			rec.Session.State = SessionActivating
		}
		if p.ArchiveB64 != "" {
			if raw, derr := decodeArchiveInput(p.ArchiveB64); derr == nil {
				rec.Archive = raw
			}
		}
		s.mu.Lock()
		s.sessions[p.Session.ID] = rec
		s.mu.Unlock()
		// The rotation tracker is a cache of what the session records, so it is
		// rebuilt here. Without this a session came back having forgotten that
		// its mandatory rotation was done, and asked for it again.
		if p.Session.RotationDone {
			s.Rotation.MarkCompleted(p.Session.ID, RotationResult{RotatedAt: p.WrittenAt})
		}
		loaded++
	}
	return loaded, nil
}

// InProgress lists the recoveries this agent is holding.
//
// Without this a recovery is reachable only through the screen that started
// it. The wait is measured in days and was deliberately made to survive the
// agent restarting — but a person who pressed back, or closed the app, had no
// way to reach the session again: the id lived in a widget and there was no
// route to rediscover it. The recovery could then be neither finished nor
// stopped, while the agent kept it alive and waiting.
//
// That defeats both halves of what the wait is for. The owner cannot finish,
// and the person who did NOT start it cannot stop it.
func (s *Service) InProgress() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.sessions))
	for _, rec := range s.sessions {
		sess := rec.Session
		// A failed recovery is not in progress. Activated and cancelled ones
		// are deleted outright, but a failure leaves the record in place — so a
		// client asking what to resume was offered something already over, and
		// showed it as waiting with a live button to finish it.
		if sess.State == SessionFailed {
			continue
		}
		// The same reading GetSession gives, so a list and a detail view cannot
		// disagree about what state something is in.
		switch sess.State {
		case SessionActivated, SessionFailed, SessionCancelled, SessionActivating:
		default:
			if sess.RotationDone {
				sess.State = SessionRotated
			} else if s.CancelGate.Remaining(parseTime(sess.CompleteAfter)) > 0 {
				sess.State = SessionPending
			}
		}
		out = append(out, s.withWhenItCanFinish(rec, sess))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt < out[j].StartedAt })
	return out
}

// mustBeKept is a session that is never forgotten as abandoned: one being
// activated, which may have written the identity in part, or one waiting for
// the identity's witnesses. Forgetting it would leave a half-restored
// identity with nothing to finish it.
func mustBeKept(sess Session) bool {
	return sess.State == SessionActivating || sess.Stage != "" || sess.WaitingFor != nil || sess.Duplicity != nil ||
		sess.PuttingBack != ""
}
