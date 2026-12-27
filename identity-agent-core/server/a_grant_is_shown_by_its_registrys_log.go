package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/schemas"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// A record of a grant or body of an AI agent or an app, or of a credential only
// the owner has issued, counts only where the logs kept here show that it was
// issued and not withdrawn (ADR-045 Amendment 5, ADR-050 Amendment 9). The record
// alone shows neither:
//
//   - it holds the credential its identifier commits to, from the issuer, to the
//     holder, of the schema and in the registry that the record names;
//   - that registry's log holds its issuing, and the issuer's key log, as far as
//     it verifies with its signatures, anchors that event;
//   - for a credential only the owner has issued, which may be in no registry, the
//     key log anchors the credential itself, and the issuer is this identity, or
//     its identifier with the contact who holds it;
//   - neither log holds its withdrawal.
//
// This is found once for each record, at a start and once a restore is live
// (settleTheCredentials), and kept in memory, so a request normally reads no log.
// A record not found then, one just issued or changed since, is looked at when it
// is first asked about, and one whose log could not be read again after a minute.
// An event kept in a credential's log, or taken out of a key log, ends what was
// found.
//
// A log that cannot be read shows nothing either way. The record does not count
// meanwhile, since what it says is all there would be to go by, and it is looked
// at again: nothing is written about it, so it counts again by itself.

// shownByTheLogs is what the logs kept here show of a credential.
type shownByTheLogs int

const (
	// shownUnread is a registry's log that could not be read.
	shownUnread shownByTheLogs = iota
	// shownKeyLogUnread is the issuer's key log that could not be read, or that
	// does not hold together as far as the event that would anchor the issuing.
	shownKeyLogUnread
	// shownNotIssued is one that no log shows to be issued as its record has it.
	shownNotIssued
	shownIssued
	shownWithdrawn
)

func (shown shownByTheLogs) unread() bool { return shown == shownUnread || shown == shownKeyLogUnread }

// lookAgainAfter is how long a log that could not be read is left before it is
// read again for the same record.
const lookAgainAfter = time.Minute

// whatTheLogsShowed is what was found, by the credential's identifier. The zero
// value has found nothing yet.
type whatTheLogsShowed struct {
	mu    sync.RWMutex
	found map[string]foundInTheLogs
	// changes counts what ended something found, so that an answer read before a
	// change is not kept after it.
	changes int
	// telling is held while the owner is told of a log that cannot be read, so
	// that two requests at once write one row.
	telling sync.Mutex
}

type foundInTheLogs struct {
	of    store.CredentialRecord
	shown shownByTheLogs
	// until is when an unread log is read again.
	until time.Time
}

// sameCredential reports whether two records say the same of what the logs are
// asked.
func sameCredential(a, b store.CredentialRecord) bool {
	return a.SAID == b.SAID && a.RegistrySAID == b.RegistrySAID && a.IssuerAID == b.IssuerAID &&
		a.HolderAID == b.HolderAID && a.SchemaSAID == b.SchemaSAID && a.AcdcJson == b.AcdcJson
}

// forget ends what was found of these credentials, or of every one where none is
// named.
func (w *whatTheLogsShowed) forget(saids ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.changes++
	if len(saids) == 0 {
		w.found = nil
	}
	for _, said := range saids {
		delete(w.found, said)
	}
}

func (w *whatTheLogsShowed) of(c store.CredentialRecord) (shown shownByTheLogs, known bool, changes int) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	f, ok := w.found[c.SAID]
	known = ok && sameCredential(f.of, c) && (!f.shown.unread() || time.Now().Before(f.until))
	return f.shown, known, w.changes
}

func (w *whatTheLogsShowed) keep(c store.CredentialRecord, shown shownByTheLogs, changes int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.changes != changes {
		return
	}
	if w.found == nil {
		w.found = map[string]foundInTheLogs{}
	}
	w.found[c.SAID] = foundInTheLogs{of: c, shown: shown, until: time.Now().Add(lookAgainAfter)}
}

// isAnAssetsGrantOrBody reports whether c is a grant or body of an AI agent or an
// app, which a computer's Controller Grant is not (a_grant_outside_a_registry.go).
func isAnAssetsGrantOrBody(c store.CredentialRecord) bool {
	return schemas.IsAssetCredential(c.SchemaSAID) && !schemas.IsControllerGrantSchema(c.SchemaSAID)
}

// isOnlyTheOwners reports whether c is of a schema only the owner has issued
// (schemas.TheOwner), one this core does not carry among them.
func isOnlyTheOwners(c store.CredentialRecord) bool {
	return schemas.WhoMayHaveItIssued(c.SchemaSAID) == schemas.TheOwner
}

// countsByItsLogs reports whether c counts only where the logs show it.
func countsByItsLogs(c store.CredentialRecord) bool {
	return isAnAssetsGrantOrBody(c) || isOnlyTheOwners(c)
}

// whatTheLogsShow is what the logs kept here show of a credential. logs keeps
// the key logs read, for a caller that asks of many; nil reads one for this. The
// owner is told of one in force by its record whose log cannot be read, when that
// is found.
func (s *CoreServer) whatTheLogsShow(c store.CredentialRecord, logs map[string]*issuersKeyLog) shownByTheLogs {
	shown, known, changes := s.logsShowed.of(c)
	if known {
		return shown
	}
	shown, err := s.readWhatTheLogsShow(c, logs)
	if err != nil {
		log.Printf("[grants] whether %s was issued could not be read, so it does not count until it can be: %v", c.SAID, err)
	}
	s.logsShowed.keep(c, shown, changes)
	if shown.unread() && isUsableStatus(c.Status) {
		s.logsShowed.telling.Lock()
		defer s.logsShowed.telling.Unlock()
		if !s.itsOwnerCanReadWhy(credentialLogNotRead, c, whyItsLogIsWaitedFor(c, shown, err)) {
			log.Printf("[identity-agent-core] credential %s is passed over, and that could not be written to Activity", c.SAID)
		}
	}
	return shown
}

func (s *CoreServer) readWhatTheLogsShow(c store.CredentialRecord, logs map[string]*issuersKeyLog) (shownByTheLogs, error) {
	raw, err := base64.StdEncoding.DecodeString(acdcAsBase64(c.AcdcJson))
	if err != nil {
		return shownNotIssued, nil
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil || c.RegistrySAID == "" && !isOnlyTheOwners(c) || cred.SAID != c.SAID || cred.Issuer != c.IssuerAID ||
		cred.Recipient != c.HolderAID || cred.SchemaSAID != c.SchemaSAID || cred.Registry != c.RegistrySAID {
		return shownNotIssued, nil
	}
	if isOnlyTheOwners(c) {
		if ours, err := s.isOurIdentifierFor(c.HolderAID, c.IssuerAID); err != nil {
			return shownKeyLogUnread, err
		} else if !ours {
			return shownNotIssued, nil
		}
	}
	// What the key log anchors: the credential itself, or its issuing in the
	// registry.
	anchored, withdrawn := c.SAID, false
	if c.RegistrySAID != "" {
		events, err := s.DataStore.GetCredentialTEL(c.RegistrySAID, c.SAID)
		if err != nil {
			return shownUnread, err
		}
		if len(events) == 0 || events[0].Kind == "rev" {
			return shownNotIssued, nil
		}
		_, issuing, err := credentialEvent(c.RegistrySAID, c.SAID, events[0].RawB64)
		if err != nil {
			return shownUnread, err
		}
		if issuing.Ilk != "iss" || issuing.SN != 0 {
			return shownNotIssued, nil
		}
		anchored, withdrawn = issuing.SAID, len(events) > 1
	}
	keyLog := logs[c.IssuerAID]
	if keyLog == nil {
		if keyLog, err = s.readIssuersKeyLog(c.IssuerAID); err != nil {
			return shownKeyLogUnread, err
		}
		if logs != nil {
			logs[c.IssuerAID] = keyLog
		}
	}
	// A withdrawal counts wherever it is held, and whether or not it can be
	// proved: it only takes away.
	if withdrawn || keyLog.withdrawn[c.SAID] {
		return shownWithdrawn, nil
	}
	switch {
	case keyLog.issued[c.SAID] == anchored:
		return shownIssued, nil
	case keyLog.broken != nil:
		return shownKeyLogUnread, keyLog.broken
	}
	return shownNotIssued, nil
}

// isOurIdentifierFor reports whether issuer is what this identity issues from to
// holder: itself, or its own identifier with the contact who is the holder.
func (s *CoreServer) isOurIdentifierFor(holder, issuer string) (bool, error) {
	if issuer == s.OwnerRootAID() {
		return true, nil
	}
	contact, err := s.DataStore.GetContact(holder)
	if err != nil {
		return false, err
	}
	return contact != nil && contact.RelationshipAID != "" && contact.RelationshipAID == issuer, nil
}

// issuersKeyLog is what an issuer's key log kept here anchors.
type issuersKeyLog struct {
	// issued is, by what it is about, the first event of its log that the key log
	// anchors, read from the events that verify, signatures
	// and all, as one log.
	issued map[string]string
	// withdrawn are those that any event kept anchors a later event of.
	withdrawn map[string]bool
	// broken is why the log does not hold together to its end, or nil. It is
	// errUnsignedKeyLog or a keyLogLacksEvent where that is what is wrong.
	broken error
}

func (s *CoreServer) readIssuersKeyLog(issuer string) (*issuersKeyLog, error) {
	records, err := s.DataStore.GetEvents(issuer)
	if err != nil {
		return nil, fmt.Errorf("the issuer's key log could not be read: %w", err)
	}
	sort.SliceStable(records, func(i, j int) bool { return records[i].SequenceNumber < records[j].SequenceNumber })
	out := &issuersKeyLog{issued: map[string]string{}, withdrawn: map[string]bool{}}
	for _, rec := range records {
		raw, _ := base64.StdEncoding.DecodeString(rec.RawBytesB64)
		// Read from the copy kept beside the published bytes too, which an event
		// that does not hold may still have.
		for _, body := range []string{string(raw), rec.EventJSON} {
			for _, said := range store.LaterEventsAnchored(sealsOf(body)) {
				out.withdrawn[said] = true
			}
		}
	}
	// One damaged event leaves what stands before it as it was. What comes after
	// it is chained to nothing.
	holds := len(records)
	if err := itsLogVerifies(issuer, records); err != nil && len(records) > 0 {
		holds = sort.Search(len(records), func(n int) bool { return itsLogVerifies(issuer, records[:n+1]) != nil })
		switch next := records[holds].SequenceNumber; {
		case issuer == s.OwnerRootAID() && len(unsignedAmong(records)) > 0 && s.keyIsElsewhere():
			out.broken = errUnsignedKeyLog
		case issuer == s.OwnerRootAID() && holds > 0 && next > holds:
			out.broken = keyLogLacksEvent(holds)
		default:
			out.broken = fmt.Errorf("the issuer's key log does not hold together after %d events: %w", holds, err)
		}
	}
	for _, rec := range records[:holds] {
		raw, err := base64.StdEncoding.DecodeString(rec.RawBytesB64)
		if err != nil {
			return nil, err
		}
		for _, a := range sealsOf(string(raw)) {
			of, place, digest := store.EventSealIn(a)
			if _, had := out.issued[of]; !had && place == "0" {
				out.issued[of] = digest
			}
		}
	}
	return out, nil
}

// sealsOf are the seals of an event, or none where it cannot be read.
func sealsOf(event string) []json.RawMessage {
	var body struct {
		A []json.RawMessage `json:"a"`
	}
	_ = json.Unmarshal([]byte(event), &body)
	return body.A
}

// itsLogVerifies judges records as aid's key log, as anybody it is shown to does:
// each event's published bytes, their order and their signatures.
func itsLogVerifies(aid string, records []store.EventRecord) error {
	signed, err := store.SignedLogOf(records)
	if err != nil {
		return err
	}
	messages, err := drivers.StoredLogMessages(signed)
	if err != nil {
		return err
	}
	// key log not taken in: a log this agent keeps its own events in.
	_, err = drivers.VerifiedLogOf(aid, messages)
	return err
}

// errKeyLogDoesNotHold is something not issued because the key log that would
// anchor it does not verify to its end: nobody could check it, and it would not
// count here.
var errKeyLogDoesNotHold = errors.New("nothing was issued, because part of this identity's key log is damaged or can't be read, " +
	"and nothing issued now would count. If trying again later doesn't help, set this Identity Agent up again from a backup made before the damage")

// keyLogLacksEvent is the same where the event of this number is missing in the
// key log. An earlier version did not keep the event that anchored a guardianship
// it made. That one can be made again from the guardianship's record, which is not
// built, and a restore would lose what came after it. Any other missing event is
// lost, and only a restore helps. The two are not told apart here, so both are said.
type keyLogLacksEvent int

func (n keyLogLacksEvent) Error() string {
	return fmt.Sprintf("nothing was issued, because this identity's key log lacks event %d, and nothing issued now would count. %s", int(n), n.whatToDo())
}

func (n keyLogLacksEvent) whatToDo() string {
	return fmt.Sprintf("If you made a guardianship with an earlier version, don't restore a backup for this: that event can be put back, "+
		"but this version can't do it yet. If you never made one, set this Identity Agent up again from a backup made before event %d", int(n))
}

// itsKeyLogHolds is nil where this identity's key log verifies to its end, and
// otherwise says what to do: discard events an earlier version wrote without the
// key, what keyLogLacksEvent says where one is missing, or else restore.
func (s *CoreServer) itsKeyLogHolds(aid string) error {
	keyLog, err := s.readIssuersKeyLog(aid)
	if err == nil {
		err = keyLog.broken
	}
	if err == nil || errors.Is(err, errUnsignedKeyLog) || errors.As(err, new(keyLogLacksEvent)) {
		return err
	}
	return fmt.Errorf("%w (%v)", errKeyLogDoesNotHold, err)
}

// refuseWhileTheKeyLogDoesNotHold answers a request to issue where this
// identity's key log does not verify, and reports whether it did.
func (s *CoreServer) refuseWhileTheKeyLogDoesNotHold(w http.ResponseWriter, aid string) bool {
	err := s.itsKeyLogHolds(aid)
	if err != nil {
		writeError(w, http.StatusConflict, "The key log isn't whole", err.Error())
	}
	return err != nil
}
