package server

import "net/http"

// A restore and a founding each bring this Identity Agent an identity, and
// only one of them can. Each refuses while the other is under way, before
// anything is written.
//
// A restore writes the archive's root seed before it imports the archive. On a
// machine being founded that replaces the seed the offered and prepared keys
// derive from, so the founding the owner's device anchors could never be
// committed. A founding during a started restore commits an identity the
// restore then imports over, or is refused at the end of its wait.

// refuseARestoreWhileBeingFounded refuses a restore on a machine whose founding
// is under way, or that was told which identity may claim it: an expectation
// admits that claimer alone (ADR-034), and a restore would give the machine
// somebody else's identity instead.
func (s *CoreServer) refuseARestoreWhileBeingFounded(w http.ResponseWriter) bool {
	if s.refuseWhileBeingFounded(w) {
		return true
	}
	if s.DataStore != nil {
		if identity, err := s.DataStore.GetIdentity(); err == nil && identity != nil {
			return false
		}
	}
	if _, restore := expectedRestore(); restore {
		// A machine told to expect a restore is restored by its owner's
		// approval alone, never by a recovery phrase (ADR-034 Amendment 3).
		writeError(w, http.StatusConflict, "This machine is waiting for a restore by approval",
			"it was told to expect a restore approved from its owner's own device, so it takes no recovery phrase")
		return true
	}
	if !expectedAdoptionHeld() {
		return false
	}
	writeError(w, http.StatusConflict, "This machine is waiting to be founded",
		"it was told which identity may claim it, so it restores no backup: only that identity may found it")
	return true
}

// refuseWhileARecoveryIsUnderWay refuses to take a root seed or bring an
// identity into being while a recovery has begun restoring onto this device and
// has not ended (recovery.Service.AnotherIsUnderWay).
func (s *CoreServer) refuseWhileARecoveryIsUnderWay(w http.ResponseWriter) bool {
	if s.DataStore == nil {
		return false
	}
	err := s.recoveryService().AnotherIsUnderWay("")
	if err == nil {
		return false
	}
	writeRefused(w, http.StatusConflict, "An earlier recovery has not ended", err)
	return true
}

// refuseAFoundingWhileRestoring refuses to offer, expect or prepare a founding
// while a restore this Identity Agent holds is under way, until that restore
// finishes or is cancelled or abandoned.
func (s *CoreServer) refuseAFoundingWhileRestoring(w http.ResponseWriter) bool {
	if _, restore := expectedRestore(); restore {
		writeError(w, http.StatusConflict, "This machine is waiting for a restore",
			"it was told to expect a restore, so it is not founded")
		return true
	}
	if s.DataStore == nil || len(s.recoveryService().InProgress()) == 0 {
		return false
	}
	writeError(w, http.StatusConflict, "This machine is being restored",
		"a restore from a backup is under way here, so nothing is founded until it finishes or is cancelled")
	return true
}
