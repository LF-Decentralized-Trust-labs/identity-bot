package server

import (
	"identity-agent-core/drivers"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// An issuer's key log is the one thing that says a credential's issuer is who
// it claims to be. There are three honest answers about it, and "checked" is
// only one: the log was read and the credential held up against it, the log
// was read and did not hold together, or no log is held here at all. The last
// is never reported as the first.
const (
	issuerChecked         = "checked"
	issuerNotCheckedFmt   = "not checked: "
	issuerNoLogHeld       = issuerNotCheckedFmt + "no key log is held for the issuer"
	issuerNoLogHeldReason = "the issuer's key log is not held here, so the credential cannot be shown to come from that issuer"
	issuerNoProof         = issuerNotCheckedFmt + "no proof of issuance"
	issuerDuplicity       = "possible duplicity: a witness of the issuer served a registry log its key log does not seal"
)

// issuerLogForVerification is the one place that reads an issuer's key log for
// checking a credential: a verified log held for a contact, given whole, with
// the bytes and signatures it was verified by (unwrapped to parsed fields, the
// engine can check the chain but no signature, and never reports the log as
// verified), else this agent's own log in the same form. Nil when neither is
// held, and for our own identifier with a contact, which is looked up nowhere
// (isOursWithAContact): checking a credential asks the watchers about its
// issuer.
func (s *CoreServer) issuerLogForVerification(issuerAid string) []map[string]interface{} {
	if kelRecord, err := s.DataStore.GetContactKEL(issuerAid); err == nil && kelRecord != nil && kelRecord.KelVerified && kelRecord.KEL != nil {
		return kelRecord.KEL
	}
	if ownEvents, err := s.DataStore.GetEvents(issuerAid); err == nil && len(ownEvents) > 0 && !s.isOursWithAContact(issuerAid) {
		return ownLogForVerification(ownEvents)
	}
	return nil
}

// ownLogForVerification gives this agent's own log the way a contact's is
// kept: each event with the bytes it was serialised as and the controller's
// signature over them. A log with any event kept without its bytes (written
// before they were kept) can only be read, so it is given as parsed events and
// the engine reports it unverified rather than passing it.
func ownLogForVerification(events []store.EventRecord) []map[string]interface{} {
	out := make([]map[string]interface{}, 0, len(events))
	for _, ev := range events {
		if ev.RawBytesB64 == "" {
			return eventRecordsToKEDs(events)
		}
		out = append(out, map[string]interface{}{
			"event_json":     ev.EventJSON,
			"raw_bytes_b64":  ev.RawBytesB64,
			"cesr_signature": ev.CesrSignature,
			// Every signature, where an event has more than one: a rotation
			// the owners name is signed by the machine's key and theirs.
			"cesr_signatures": ev.ControllerSignatures(),
		})
	}
	return out
}

// issuanceLog is a credential's transaction log as handed to the verifier,
// with whether it is proven to hold every event its issuer sealed. That is a
// property of the type, not of where a caller got the log from: only a log
// proven complete may stand for "not revoked".
type issuanceLog struct {
	events []string
	// provenComplete is true only for a log fetched from the issuer's
	// witnesses and checked seal-for-seal against the issuer's caught-up key
	// log (registryLogFromWitnesses). A log kept here may be partial, so it is
	// never proven, and can only add a revocation.
	provenComplete bool
	// duplicity is set when a witness served events the issuer's key log does
	// not seal; verifyCredentialHere puts it in the verification result.
	duplicity *telDuplicity
	// issuerKel is the issuer's key log to check the credential against: the
	// one given, or a longer one verified while asking the witnesses, which the
	// caller must use in place of the one it passed.
	issuerKel []map[string]interface{}
	// witnessesAsked is whether the issuer's witnesses were asked for this log,
	// and witnessesLevel whether enough of them hold issuerKel as far as it goes
	// and agree on the credential.
	witnessesAsked, witnessesLevel bool
	// stopped is set where the issuer's caught-up key log may not be relied on
	// (checkKeyLog): then nothing here may be used.
	stopped error
}

// issuanceLogForVerification is the credential's transaction log: the events
// of the credential in the registry it names, as they were published. Empty
// when the credential names no registry or none is held, in which case the
// engine reports the issuance as not proved.
//
// A log not held here is asked of the issuer's witnesses when the issuer's
// verified key log is (registryLogFromWitnesses); what they serve is checked
// against that key log before it is used, and only that log is proven complete.
func (s *CoreServer) issuanceLogForVerification(cred *keri.Credential, issuerKel []map[string]interface{}) issuanceLog {
	if cred == nil {
		return issuanceLog{issuerKel: issuerKel}
	}
	said, registry := cred.SAID, cred.Registry
	if said == "" || registry == "" {
		return issuanceLog{issuerKel: issuerKel}
	}
	events, err := s.DataStore.GetCredentialTEL(registry, said)
	if err != nil || len(events) == 0 {
		if cred.Issuer == "" || len(issuerKel) == 0 {
			return issuanceLog{issuerKel: issuerKel}
		}
		fetched, dup, kel, level := s.registryLogFromWitnesses(telClient, cred.Issuer, registry, said, issuerKel)
		moved := false
		if len(kel) > len(issuerKel) {
			if kel, moved, err = s.checkCaughtUpIssuer(cred.Issuer, kel); err != nil {
				return issuanceLog{stopped: err}
			}
		}
		// Proven complete against the log it was read beside. Where a watcher
		// holds a later one, a revocation may be sealed in what follows.
		return issuanceLog{events: fetched, provenComplete: len(fetched) > 0 && !moved, duplicity: dup, issuerKel: kel,
			witnessesAsked: true, witnessesLevel: level && !moved}
	}
	out := make([]string, 0, len(events))
	for _, ev := range events {
		out = append(out, ev.RawB64)
	}
	return issuanceLog{events: out, issuerKel: issuerKel}
}

// issuerVerdict folds what is known of the issuer's log into the engine's
// verdict. A credential whose issuer could not be checked is never verified:
// without the log nothing says the issuer is who the credential claims, and a
// forger who names an issuer nobody here knows would otherwise pass. It is
// reported as not checked, never as failed or as passed.
func issuerVerdict(res *drivers.DriverVerifyCredentialResponse, logHeld bool) (status string) {
	if res == nil {
		res = &drivers.DriverVerifyCredentialResponse{}
	}
	if logHeld {
		if dup, _ := res.Checks[checkPossibleDuplicity].(bool); dup {
			res.Verified = false
			return issuerDuplicity
		}
		// The log says who the issuer is, not that it issued this credential.
		// The engine proves that from the credential's registry and the issuer's
		// log, and says so in "issuance_proved"; anything but true is not proved.
		if proved, _ := res.Checks["issuance_proved"].(bool); proved {
			return issuerChecked
		}
		res.Verified = false
		return issuerNoProof
	}
	if res.Checks == nil {
		res.Checks = map[string]interface{}{}
	}
	res.Checks["issuer_kel"] = nil
	res.Verified = false
	res.Errors = append(res.Errors, issuerNoLogHeldReason)
	return issuerNoLogHeld
}
