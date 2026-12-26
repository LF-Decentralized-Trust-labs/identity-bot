package server

import (
	"errors"
	"fmt"
	"log"
	"slices"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A grant or body of an AI agent or an app is issued into the identity's
// registry, where its withdrawal is an event anybody can check
// (issueAssetCredential). One whose record names no registry, or that the logs
// kept here do not show as issued, is not taken for one: whoever asks whether it
// is in force passes over it (ADR-045 Amendment 5). Whoever asks what there is to
// withdraw still finds it.
//
// A computer's Controller Grant is not among them. What lets a computer in is
// its row in the list of computers its owner authorized, which only authorizing
// it makes (theGrantDoesNotStand), and what it may authorize rests on its
// grant's log in the registry (grantStillStands).

// isInForce reports whether c may be taken as standing: its record says it does
// and, for a grant or body of an AI agent or an app and for a credential only the
// owner has issued, the logs show it issued and not withdrawn.
func (s *CoreServer) isInForce(c store.CredentialRecord) bool { return s.isInForceBy(c, nil) }

// isInForceBy is isInForce for a caller that asks of many: logs keeps the key logs
// read (whatTheLogsShow).
func (s *CoreServer) isInForceBy(c store.CredentialRecord, logs map[string]*issuersKeyLog) bool {
	return isUsableStatus(c.Status) && (!countsByItsLogs(c) || s.whatTheLogsShow(c, logs) == shownIssued)
}

// wasNeverIssued reports whether c is one that counts only by its logs and that no
// log shows as issued, whatever became of it since. One whose log cannot be read
// is not said to be one. logs is as for whatTheLogsShow.
func (s *CoreServer) wasNeverIssued(c store.CredentialRecord, logs map[string]*issuersKeyLog) bool {
	return countsByItsLogs(c) && s.whatTheLogsShow(c, logs) == shownNotIssued
}

// toWithdrawOf are the grants of these schemas that this identity issued to
// holder and that are not withdrawn, newest first, those outside a registry too:
// what a new grant replaces.
func (s *CoreServer) toWithdrawOf(holder string, schemaSAIDs []string) []store.CredentialRecord {
	var out []store.CredentialRecord
	for _, c := range s.credentialsOfAnyHeldBy(holder, schemaSAIDs, s.OwnerRootAID(), false) {
		if isUsableStatus(c.Status) {
			out = append(out, c)
		}
	}
	return out
}

// settleWhatTheLogsShow finds what the logs show of every credential that counts
// only by them, reading each key log once, and writes one Activity row for each that is recorded as
// standing and passed over, once, so its owner reads which it is and what to
// do. It changes the record only of one that a log shows withdrawn, which it
// records as revoked: one withdrawn in its issuer's key log is recorded so before
// (store.SettleCredentials), so what is left is one that its registry's log alone
// shows withdrawn. A row that cannot be written is tried again at the next
// start.
func (s *CoreServer) settleWhatTheLogsShow() {
	s.logsShowed.forget()
	creds, err := s.DataStore.GetCredentials()
	if err != nil {
		log.Printf("[identity-agent-core] which grants were issued could not be read: %v", err)
		return
	}
	logs := map[string]*issuersKeyLog{}
	for _, c := range creds {
		// A credential of an owner-only kind that somebody else issued is received,
		// which never counts.
		if !isAnAssetsGrantOrBody(c) && !(isOnlyTheOwners(c) && isUsableStatus(c.Status)) {
			continue
		}
		shown := s.whatTheLogsShow(c, logs)
		if !isUsableStatus(c.Status) {
			continue // what it was is asked where the newest grant is looked for
		}
		switch shown {
		case shownWithdrawn:
			if err := s.DataStore.UpdateCredentialStatus(c.SAID, "revoked"); err != nil {
				log.Printf("[identity-agent-core] credential %s is withdrawn in its log and could not be recorded so: %v", c.SAID, err)
			}
		case shownNotIssued:
			if !s.itsOwnerCanReadWhy(credentialStatusNotKnown, c, whyItIsPassedOver(c)) {
				log.Printf("[identity-agent-core] credential %s is passed over, and that could not be written to Activity", c.SAID)
			}
		}
	}
}

// whyItIsPassedOver is what the owner reads of a credential that no log shows as
// issued, and what to do if it is still wanted: a grant is given again, a body
// comes from approving the machine it runs on, and any other is issued again. What to do is said before the
// name it was given, since a name too long for the row is cut.
func whyItIsPassedOver(c store.CredentialRecord) string {
	kind, holder := kindAndHolderOf(c)
	why := "the log of the registry its record names does not show that it was issued"
	if isOnlyTheOwners(c) {
		why = "no key log kept here shows that you issued it"
	} else if c.RegistrySAID == "" {
		why = "its record names no registry, so nothing kept here shows that it was issued"
	}
	return fmt.Sprintf("This %s is not in force here, because %s. "+
		"Check whether you gave it. If it is still wanted, %s. Issued %s to %s.", kind, why, howItIsGivenAgain(c), c.IssuedAt, holder)
}

func howItIsGivenAgain(c store.CredentialRecord) string {
	switch {
	case isOnlyTheOwners(c):
		return "issue it again"
	case !slices.Contains(grantSchemaSAIDsHeld, c.SchemaSAID):
		return "approve its machine again"
	}
	return "grant it again"
}

// credentialLogNotRead is the Activity row of a credential that does not count
// while the log that would show its issuing cannot be read.
const credentialLogNotRead = "credential.log_not_read"

// whyItsLogIsWaitedFor is what the owner reads of one of those: that it counts
// again once the log can be read, and what to do where the log is damaged and
// never will be. A damaged log of the credential's own is left behind by granting
// again; a damaged key log is not, since what is issued next is anchored in it.
// err is why it could not be read (issuersKeyLog.broken): events an earlier version
// wrote without the key are discarded, and where one is missing keyLogLacksEvent
// says what to do. That comes before the name, since a row too long is cut.
func whyItsLogIsWaitedFor(c store.CredentialRecord, shown shownByTheLogs, err error) string {
	kind, holder := kindAndHolderOf(c)
	mends := "It is in force again once that log can be read. If that doesn't happen by itself, "
	var lacks keyLogLacksEvent
	switch {
	case errors.Is(err, errUnsignedKeyLog):
		mends = "Your key log holds events an earlier version wrote without your key: " +
			"discard them (POST /api/key-log/unsigned-events/discard), then " + howItIsGivenAgain(c)
	case errors.As(err, &lacks):
		mends = fmt.Sprintf("Your key log lacks event %d. %s", int(lacks), lacks.whatToDo())
	case shown == shownKeyLogUnread:
		mends += "your key log is damaged: set this Identity Agent up again from a backup made before the damage"
	default:
		mends += howItIsGivenAgain(c)
	}
	return fmt.Sprintf("This %s is not in force here for now, because the log that shows whether it was issued could not be read. "+
		"%s. Issued %s to %s.", kind, mends, c.IssuedAt, holder)
}

func kindAndHolderOf(c store.CredentialRecord) (kind, holder string) {
	kind, holder = "credential", c.HolderAID
	if known := schemas.Get(c.SchemaSAID); known != nil {
		kind = known.Name + " credential"
	}
	if name, _ := credentialAttributes(&c)["name"].(string); name != "" {
		holder = fmt.Sprintf("%s (%s)", holder, name)
	}
	return kind, holder
}
