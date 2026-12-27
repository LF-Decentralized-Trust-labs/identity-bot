package server

import (
	"fmt"
	"log"

	"identity-agent-core/activitylog"
	"identity-agent-core/permission"
	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// credentialStatusNotKnown is the Activity row of a credential that is not in
// force here: one recorded as revoked because nothing shows whether it stands, or
// a grant or body that is passed over (whyItIsPassedOver).
const credentialStatusNotKnown = "credential.status_not_known"

// settleTheCredentials settles the records that have both an anchor and the
// status of a received credential, those revoked with no registry on record, and
// those in force that the key log here revokes (store.SettleCredentials), and logs
// how many were given what status. One that
// nothing shows to stand is recorded as revoked only after its owner can read why
// in Activity: where that row cannot be written, the record stays as it is until
// the next start, and no grant rests on it.
//
// It changes the records kept here alone. What is done of a withdrawn credential
// at other times is done of these too: a revocation its issuer's key log does
// not hold is written there, or asked of the device that holds the key.
//
// What the logs show of each grant and body is found here too, once the records
// are settled, since it is asked at the same two moments: at a start and once a
// restore is live (settleWhatTheLogsShow).
func (s *CoreServer) settleTheCredentials() {
	defer s.settleWhatTheLogsShow()
	did, err := s.DataStore.SettleCredentials()
	if err != nil {
		log.Printf("[identity-agent-core] the credential records could not be settled: %v", err)
		return
	}
	var said []string
	for _, c := range did.NotKnown {
		if s.itsOwnerCanReadWhy(credentialStatusNotKnown, c, whyItIsNotInForce(c)) {
			said = append(said, c.SAID)
		} else {
			log.Printf("[identity-agent-core] credential %s: that its status is not known could not be written to Activity, so its record was left as it is", c.SAID)
		}
	}
	if len(said) > 0 {
		if err := s.DataStore.EndCredentialsNotKnown(said); err != nil {
			log.Printf("[identity-agent-core] the %d credentials whose status is not known could not be settled: %v", len(said), err)
			said = nil
		}
	}
	ended, left := len(said), len(did.NotKnown)-len(said)
	if did.NamedAgain > 0 {
		log.Printf("[identity-agent-core] %d credential records name the registry they were issued in again", did.NamedAgain)
	}
	if len(did.To)+ended+left > 0 {
		log.Printf("[identity-agent-core] credential records settled by what is known of each: %d withdrawing, %d superseded, %d revoked; "+
			"%d not known, recorded as revoked and to be issued again (Activity names each); %d left for the next start",
			did.To[credentialStatusWithdrawing], did.To["superseded"], did.To["revoked"], ended, left)
	}
	if did.Ended > 0 {
		s.EventHub.AskAgain() // what was open on the strength of one ends with it
	}
}

// itsOwnerCanReadWhy writes the Activity row, of the kind row, that says why a
// credential is not in force here, once for each credential, and reports whether
// there is one. Where Activity cannot be read it writes none, since there may be
// one already.
func (s *CoreServer) itsOwnerCanReadWhy(row string, c store.CredentialRecord, why string) bool {
	if s.ActivityLog == nil {
		return false
	}
	seen, err := s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{
		CapabilityID: row, CorrelationID: c.SAID, Limit: 1})
	if err != nil || len(seen) > 0 {
		return err == nil
	}
	return s.ActivityLog.RecordGovernanceEvent(permission.CallerContext{
		CorrelationID: c.SAID, Transport: "core", Reason: clampWhy(why),
	}, row, "ok") != 0
}

// whyItIsNotInForce is what the owner reads of a credential whose status is not
// known, and what to do about it. A computer's grant is spoken of as the
// computer, by the name the owner gave it, and an employee is named as their
// credential names them; a name too long for the row is cut after what to do has
// been said.
func whyItIsNotInForce(c store.CredentialRecord) string {
	if schemas.IsControllerGrantSchema(c.SchemaSAID) {
		name := labelOfGrant(c)
		if name == "" {
			name = c.HolderAID
		}
		return fmt.Sprintf("Whether a computer may still act for you could not be known, so it is not let in. "+
			"If you still want it, authorize it again. Authorized %s: %s", c.IssuedAt, name)
	}
	kind := "credential"
	if known := schemas.Get(c.SchemaSAID); known != nil {
		kind = known.Name + " credential"
	}
	holder, _ := credentialAttributes(&c)["employee_name"].(string)
	if holder == "" {
		holder = c.HolderAID
	}
	return fmt.Sprintf("Whether this %s is still valid could not be known, so it is not in force here. "+
		"If it is still wanted, issue it again. Issued %s to %s.", kind, c.IssuedAt, holder)
}
