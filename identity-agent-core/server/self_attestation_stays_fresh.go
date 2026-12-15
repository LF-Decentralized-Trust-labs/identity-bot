package server

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"identity-agent-core/internal/jsonreply"
	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// This Identity Agent attests itself (secureenclave.Runner), and refuses to
// vouch for a sign-in once that attestation is older than its cadence. Two
// things here keep that refusal for real problems: a way for the app in front
// of it to ask for a renewal the moment it comes back to the foreground, and a
// word to the owner when an attestation fails, so they hear of it before a
// sign-in is refused rather than from the refusal.

// newAttestationRunner is the self-attestation runner, wired to tell the owner
// when it fails. A nil signer is this platform's own.
func (s *CoreServer) newAttestationRunner(dataDir string, signer secureenclave.PlatformSigner) *secureenclave.Runner {
	return secureenclave.NewRunner(secureenclave.RunnerConfig{
		DataDir:   dataDir,
		Signer:    signer,
		OnFailure: s.tellTheOwnerSelfAttestationFailed,
	})
}

// handleRefreshSelfAttestation renews the self-attestation if it is due (half
// a cadence old, or missing) and answers with its freshness. Owner-only: it is
// under /api and named in neither the public nor the scoped list. Asking when
// nothing is due costs a clock read.
func (s *CoreServer) handleRefreshSelfAttestation(w http.ResponseWriter, r *http.Request) {
	if s.AttestationRunner == nil {
		writeError(w, http.StatusServiceUnavailable, "This Identity Agent does not attest itself", "")
		return
	}
	// A failure is not an error of this request: it is reported in the
	// freshness below, and to the owner by the runner.
	_ = s.AttestationRunner.RefreshIfDue(r.Context())
	jsonreply.Write(w, http.StatusOK, freshnessFromState(s.AttestationRunner.Freshness()))
}

// tellTheOwnerSelfAttestationFailed puts a failed self-attestation in front of
// the owner, where they already look (the notifications /api/alerts returns),
// as tellTheOwnerAShareWasAskedFor does. The runner calls it once when
// attestation starts failing, not at every retry.
//
// Its id names the last record kept on disk, so one run of failures is one
// notification even across restarts of the core (a phone may restart it each
// time its app comes back), since a notification with an id already stored is
// not written again.
//
// A failure to write it is logged and nothing else: the runner keeps trying
// either way, and the reason is also in the freshness the gate reports.
func (s *CoreServer) tellTheOwnerSelfAttestationFailed(reason string, lastSaved time.Time) {
	if s.DataStore == nil {
		return
	}
	hours := 0
	if s.AttestationRunner != nil {
		hours = s.AttestationRunner.CadenceHours()
	}
	since := "never"
	if !lastSaved.IsZero() {
		since = lastSaved.UTC().Format(time.RFC3339Nano)
	}
	if err := s.DataStore.SaveNotification(store.Notification{
		ID:       "self-attestation-failed-since-" + since,
		Kind:     "attestation.self_check_failed",
		Severity: "warning",
		Title:    "This Identity Agent could not check itself",
		Body: fmt.Sprintf("It checks regularly that its software and its secure hardware are "+
			"unchanged, and approves sign-ins only while its last good check is under %d hours "+
			"old. The latest check failed: %s. It keeps trying. If it goes on failing, "+
			"sign-ins will be refused once the last good check is %d hours old.", hours, reason, hours),
		Payload: reason,
		Status:  store.NotificationUnread,
	}); err != nil {
		log.Printf("[secureenclave] self-attestation failed and the owner could not be told: %v", err)
	}
}
