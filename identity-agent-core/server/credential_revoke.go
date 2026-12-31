package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"

	"identity-agent-core/backup"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/internal/jsonreply"
)

// handleRevokeCredential revokes a credential. For a registry-backed credential it
// emits a cryptographic TEL revocation (rev) event anchored in the issuer KEL — that
// seal in the issuer's signed KEL is a third-party-verifiable revocation proof —
// then marks the record revoked. For a legacy credential it falls back to a local
// status change. Either way the record is kept for audit (distinct from DELETE),
// and anything bound to it (e.g. a capability grant) is denied on next use. One
// somebody else issued is not revoked here, and answers 409: its holder deletes
// it. One of a schema that is the owner's, only the owner revokes.
func (s *CoreServer) handleRevokeCredential(w http.ResponseWriter, r *http.Request) {
	said := chi.URLParam(r, "said")
	if said == "" {
		writeError(w, http.StatusBadRequest, "Missing SAID", "credential SAID is required")
		return
	}
	rec, err := s.DataStore.GetCredential(said)
	if err != nil || rec == nil {
		writeError(w, http.StatusNotFound, "Credential not found", said)
		return
	}
	if !s.mayBeWithdrawnHere(w, r, rec.SchemaSAID) {
		return
	}
	// Done is what the issuer's key log says, not the record: one recorded as
	// revoked before its revocation could be made is still to be withdrawn.
	if s.whatTheLogSaysOf(*rec)[said].revoked {
		if rec.Status != "revoked" {
			err = s.recordWithdrawn(said, "revoked")
			s.credentialWithdrawn("a credential was revoked")
		}
		if err != nil {
			writeCredentialRefused(w, "Failed to revoke credential", err)
			return
		}
		jsonreply.Write(w, http.StatusOK, map[string]any{"said": said, "status": "revoked", "already": true})
		return
	}

	// A machine in force may end a grant too; only what the owner ends is asked
	// of the device that holds the key as the owner's (groupOf).
	telRevoked, status, err := s.withdrawInTurn(rec, theGateAdmittedTheOwner(r))
	if refuseWhileARecoveryIsPutBack(w, err) {
		return
	}
	if errors.Is(err, store.ErrCredentialNotIssuedHere) {
		writeCredentialRefused(w, "Failed to revoke credential", err)
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "TEL revocation failed", err.Error())
		return
	}
	log.Printf("[credential] %s %s (schema %s, holder %s, tel=%v)", status, said, rec.SchemaSAID, rec.HolderAID, telRevoked)
	jsonreply.Write(w, http.StatusOK, map[string]any{"said": said, "status": status, "tel_revoked": telRevoked})
}

// revokeIssuedCredential writes the revocation of a credential this identity
// issued into its registry's log, and anchors it in the issuer's key log, which
// is the proof anybody else checks. A credential issued outside a registry has
// no log to write to, and reports false.
//
// It does not change the stored status; the caller does, once it has decided
// the revocation is the one it meant.
//
// The revocation and its anchor are kept together before this returns. If they
// cannot be, the revocation fails and the caller leaves the credential as it
// was: nothing is recorded as revoked that cannot be proved revoked. Two
// revocations of one credential at once make one: the second finds the first
// already kept and reports it.
func (s *CoreServer) revokeIssuedCredential(rec *store.CredentialRecord) (bool, error) {
	if rec.RegistrySAID == "" || rec.IssSAID == "" || s.KeriDriver == nil {
		return false, nil
	}
	defer lockCredential(rec.SAID)()
	if s.alreadyRevoked(rec.RegistrySAID, rec.SAID) {
		// Kept, and its anchor may since have left the key log (a rotation can
		// supersede it): then it is anchored again.
		switch says := s.whatTheLogSaysOf(*rec)[rec.SAID]; {
		case says.unread:
			return false, fmt.Errorf("whether the key log holds the revocation of %s cannot be read", rec.SAID)
		case says.issued && !says.revoked:
			if err := s.recordTheRemoval(*rec); err != nil {
				return false, fmt.Errorf("the revocation of %s was not anchored again: %w", rec.SAID, err)
			}
		}
		return true, nil
	}
	keptInside := s.engineKeepsCredentialLogs()
	resp, err := s.KeriDriver.RevokeCredential(rec.IssuerAID, rec.SAID, rec.RegistrySAID, rec.IssSAID)
	if err == nil && !keptInside {
		err = s.keepAfter(rec.IssuerAID, resp.SequenceNumber, resp.IxnRawBytesB64, resp.RevRawBytesB64)
	}
	if err != nil {
		return false, fmt.Errorf("the revocation of %s was not made: %w", rec.SAID, err)
	}
	log.Printf("[credential] TEL-revoked %s (rev %s, registry %s)", rec.SAID, resp.RevSaid, rec.RegistrySAID)
	return true, nil
}

// withdrawCredential withdraws a credential this identity issued and records
// it so, returning whether its revocation is in the registry's log now and
// the status it is left with.
//
// Where the identity's key is on another device nothing is written into the
// key log here: the credential is marked withdrawing, which is never in
// force, and its revocation is asked of that device on the signing-request
// queue (the_device_log_is_adopted.go). It is revoked when that is signed. One
// recorded as revoked already stays recorded so while its revocation is asked.
//
// A machine's grant is withdrawn so only where the owner removes or replaces the
// machine, so it is the owner's; what else ends here a machine in force can end as
// well.
func (s *CoreServer) withdrawCredential(rec *store.CredentialRecord) (bool, string, error) {
	return s.withdrawInTurn(rec, rec != nil && schemas.IsControllerGrantSchema(rec.SchemaSAID))
}

// withdrawInTurn is withdrawCredential, where owner says whether it is the owner who
// asks (askToWithdraw).
func (s *CoreServer) withdrawInTurn(rec *store.CredentialRecord, owner bool) (bool, string, error) {
	if s.withdrawnByTheDevice(rec) {
		if err := s.recordWithdrawn(rec.SAID, credentialStatusWithdrawing); err != nil {
			return false, "", err
		}
		if err := s.askToWithdraw(rec.SAID, owner); err != nil && !errors.Is(err, errAlreadyAsked) {
			return false, credentialStatusWithdrawing, fmt.Errorf("it is no longer in force here, and its withdrawal could not be asked for: %w", err)
		}
		s.credentialWithdrawn("a credential is being withdrawn")
		return false, credentialStatusWithdrawing, nil
	}
	revoked, err := s.revokeIssuedCredential(rec)
	if err != nil {
		return false, "", err
	}
	err = s.recordWithdrawn(rec.SAID, "revoked")
	// Whatever an add-on gave on the strength of a credential ends once the
	// credential is withdrawn: revoking an AI agent ends its access at once,
	// not when what it was lent lapses.
	s.credentialWithdrawn("a credential was revoked")
	return revoked, "revoked", err
}

// recordWithdrawn records a credential issued here as withdrawn, in the status
// given, and asks for a backup, as one is asked for when a credential is issued.
func (s *CoreServer) recordWithdrawn(said, status string) error {
	err := s.DataStore.UpdateCredentialStatus(said, status)
	if status == "revoked" {
		s.markGaveBack(said, false) // nothing is left to ask the owner
	}
	if err == nil {
		s.notifyBackupEvent(backup.EventCredential)
	}
	return err
}

// withdrawnByTheDevice reports whether a credential's revocation must be
// signed on the device that holds the issuer's key.
func (s *CoreServer) withdrawnByTheDevice(rec *store.CredentialRecord) bool {
	if rec == nil || rec.RegistrySAID == "" {
		return false
	}
	identity, err := s.DataStore.GetIdentity()
	return err == nil && identity != nil && identity.AID == rec.IssuerAID && s.keyIsElsewhere()
}
