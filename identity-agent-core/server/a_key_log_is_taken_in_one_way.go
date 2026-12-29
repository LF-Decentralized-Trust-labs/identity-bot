package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/store"
	"identity-agent-core/watcher"
)

// Somebody else's key log is taken in one way.
//
// A key log reaches this Identity Agent by many roads: an address the owner
// adds or scans, an introduction, a first message, a contact's own address
// read again, the contact's witnesses, and the log of whoever issued a
// credential. Whether it may be relied on is one question with one answer, so
// every road asks it here (checkKeyLog):
//
//  1. the standing watchers and this agent's own record, together with every
//     alert still open about the identity (watcher.Service.VerifyKel). Two
//     signed histories of one identity stop it, whichever road it came by. A
//     later log a watcher shows takes the place of the one shown.
//  2. the log itself: that it derives the identifier and that every event is
//     signed by the key in force.
//
// A log is kept only from what that check gave back (keepCheckedKeyLog takes
// nothing else), so there is no way to keep one that was not asked about.
// TestEveryKeyLogIsTakenInByTheOneCheck reads this package and names any code
// that goes round it.
//
// What the check does not refuse on is as much part of it. No watcher set, a
// watcher that cannot be reached, and a watcher that cannot back up what it
// says are each the same as no watcher (ADR-075, item 7): with no alert open
// the log goes on to step 2. A rotation, and a recovery rotation that replaces
// interactions, are an identity moving on, not two histories.
//
// A log somebody sent unasked (watcher.SourceUnasked) is refused on the same
// proof, and on an alert already open. It raises no alert and changes nothing
// the watcher part remembers of the identity: whoever sent it chose whom it
// names.

// shownKeyLog is a key log as it was shown here, and by whom.
type shownKeyLog struct {
	AID string
	// Records is the log. Empty where whoever answered published none: then
	// only the open alerts can be asked, and they are.
	Records []map[string]interface{}
	// ServedKey is the key named beside the log. It is reported where the log
	// itself names none, and never makes a log verified.
	ServedKey string
	Receipts  map[string][]map[string]interface{}
	Source    watcher.SourceType
	// From is the address the log was read at, where there is one.
	From string
	// Watchers are the ones the identity names for itself (advisory).
	Watchers []string
}

// checkedKeyLog is what checkKeyLog found. Only checkKeyLog makes one.
type checkedKeyLog struct {
	aid string
	// records is the log to go on with: the one shown, or the later one a
	// watcher or this agent's own record holds.
	records []map[string]interface{}
	// verified is whether the log derives the identifier, is signed throughout
	// and names a current key. Verified with no key is not verified: beside a
	// key the log did not give, the mark would vouch for whatever was served.
	verified         bool
	key              string
	witnessed        bool
	witnessThreshold int
	errors           []string
	// notRun is why the log could not be verified either way, where the engine
	// could not say.
	notRun error
	// unasked is a log nobody here asked for (watcher.SourceUnasked).
	unasked bool
}

// keyLogStopped is a key log that may not be relied on: the identity has shown
// two histories, or the check could not be completed.
type keyLogStopped struct {
	aid    string
	result *watcher.VerifyKelResult
}

func (e *keyLogStopped) Error() string {
	if e.result.Duplicity() {
		return fmt.Sprintf("%s has shown two different key histories, so neither is trusted until that is settled: %s", e.aid, e.result.Reason)
	}
	return fmt.Sprintf("the key history of %s could not be checked, so it is not trusted: %s", e.aid, e.result.Reason)
}

// stoppedKeyLog is the refusal in err, nil where err is none.
func stoppedKeyLog(err error) *keyLogStopped {
	var stopped *keyLogStopped
	if errors.As(err, &stopped) {
		return stopped
	}
	return nil
}

// checkKeyLog is the one check of somebody else's key log. Its error is always
// a *keyLogStopped. A log that merely does not verify is no error: it is given
// back as not verified, and the caller says what that is worth.
//
// It runs to its end though whoever called hangs up: a question to a watcher
// that ended with the caller's connection would read as a watcher that is away.
// Each question has its own time limit.
func (s *CoreServer) checkKeyLog(ctx context.Context, shown shownKeyLog) (checkedKeyLog, error) {
	ctx = context.WithoutCancel(ctx)
	records, res := s.watchedLog(ctx, shown.AID, shown.Records, shown.Source, shown.From, shown.Watchers)
	if res != nil && res.Stopped() {
		// A key that was good a moment ago is not used again on the strength of
		// that moment.
		s.forgetKelCheck(shown.AID)
		return checkedKeyLog{}, &keyLogStopped{aid: shown.AID, result: res}
	}
	out := checkedKeyLog{aid: shown.AID, records: records, key: shown.ServedKey, unasked: shown.Source == watcher.SourceUnasked}
	if len(records) == 0 {
		return out, nil
	}
	// From the bytes the log was published as, where they came with it. Parsed
	// events alone cannot show that the inception derives this identifier or
	// that anything was signed, and the engine then reports it unverified.
	var val *drivers.DriverValidateKELResponse
	var err error
	// The bytes can be verified without an engine too, so a device that has none
	// still follows a contact's rotations.
	in, signed := drivers.ValidateKELInputFromRecords(shown.AID, records)
	if signed {
		in.Receipts = drivers.WitnessReceiptsFromWire(shown.Receipts)
	}
	switch {
	case signed && s.KeriDriver != nil:
		val, err = s.KeriDriver.ValidateKELBytes(in)
	case signed:
		val, err = drivers.ValidateKELFromBytes(in)
	case s.KeriDriver != nil:
		val, err = s.KeriDriver.ValidateKEL(shown.AID, records)
	default:
		err = errors.New("the log came without its signed bytes, and this device has no key engine")
	}
	if err != nil {
		out.notRun, out.errors = err, []string{err.Error()}
		return out, nil
	}
	out.verified = val.KelVerified && val.CurrentPublicKey != ""
	out.witnessed, out.witnessThreshold = val.Witnessed, val.WitnessThreshold
	out.errors = val.ValidationErrors
	if val.CurrentPublicKey != "" {
		out.key = val.CurrentPublicKey
	}
	return out, nil
}

// keepCheckedKeyLog is the one place a contact's key log is kept. The store
// refuses one that does not carry on from the verified log it holds
// (store.ErrLogDoesNotExtend).
//
// One sent unasked that only adds interactions to the log held changes no key.
// The log held then stays, and nil is returned. Nothing is lost: the key is the
// same, and the rest is read when the contact's address is next asked.
func (s *CoreServer) keepCheckedKeyLog(checked checkedKeyLog) error {
	if checked.unasked && checked.verified {
		held, err := s.DataStore.GetContactKEL(checked.aid)
		if err != nil {
			return err
		}
		if held != nil && held.KelVerified && onlyAddsInteractions(held.KEL, checked.records) {
			return nil
		}
	}
	return s.DataStore.SaveContactKEL(store.ContactKELRecord{
		AID: checked.aid, KEL: checked.records, KelVerified: checked.verified, Witnessed: checked.witnessed,
		CurrentPublicKey: checked.key, EventsValidated: len(checked.records), ValidationErrors: checked.errors,
		ValidatedAt: time.Now().UTC().Format(time.RFC3339),
	})
}

// onlyAddsInteractions is whether shown, a verified log, is held, event for
// event, with nothing but interactions after it. A recovery is not, nor is a
// second history.
func onlyAddsInteractions(held, shown []map[string]interface{}) bool {
	read, ok := drivers.RecordsFromVerifiedBytes(shown)
	return ok && len(read) >= len(held) && theSameLog(read[:len(held)], held) &&
		len(establishmentsOf(read[len(held):])) == 0
}

// whyNotVerified is the first thing wrong with a log that did not verify.
func (c checkedKeyLog) whyNotVerified() string {
	if len(c.errors) > 0 {
		return c.errors[0]
	}
	return "their key history did not check out, or named no current key"
}

// issuerForVerification is what a credential is checked against: its issuer's
// key log, checked here, and the credential's transaction log. Every route that
// checks a credential reads its issuer through this one function, so none calls
// valid what another refuses.
//
// The key log is empty where none is held for the issuer. An error is always a
// *keyLogStopped, and then nothing of the credential may be relied on.
func (s *CoreServer) issuerForVerification(ctx context.Context, cred *keri.Credential) (issuanceLog, error) {
	var held []map[string]interface{}
	if cred.Issuer != "" {
		held = s.issuerLogForVerification(cred.Issuer)
	}
	if held != nil {
		checked, err := s.checkKeyLog(ctx, shownKeyLog{AID: cred.Issuer, Records: held, Source: watcher.SourceCredential})
		if err != nil {
			return issuanceLog{}, err
		}
		held = checked.records
	}
	found := s.issuanceLogForVerification(cred, held)
	return found, found.stopped
}

// checkCaughtUpIssuer checks an issuer's key log that its witnesses extended
// beyond the one held, and keeps it where the issuer is a contact. The log it
// gives back is the one to go on with; moved says it is not the one given.
func (s *CoreServer) checkCaughtUpIssuer(issuer string, kel []map[string]interface{}) (now []map[string]interface{}, moved bool, err error) {
	checked, err := s.checkKeyLog(context.Background(), shownKeyLog{AID: issuer, Records: kel, Source: watcher.SourceCredential})
	if err != nil {
		log.Printf("[verify] the key log the witnesses of %s hold is not taken: %v", issuer, err)
		return nil, false, err
	}
	s.keepCaughtUpKeyLog(checked)
	return checked.records, !theSameLog(kel, checked.records), nil
}
