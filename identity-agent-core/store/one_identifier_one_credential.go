package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/iacrypto"
)

// One identifier, one credential: what may be written under a credential's
// identifier, and when its record may be changed or removed.
//
//   - A received ACDC is kept only under the identifier its contents digest to
//     and the issuer its contents name. A document of another kind, which has no
//     digest to check, is taken in by hand under the identifier it states. Both
//     are checked first (checkBeforeKeeping). Received again, a credential
//     changes nothing of what is held, but that the owner taking in by hand one
//     that waits accepts it.
//   - A received credential that names an identity kept here as its issuer is
//     kept only where that identity's key log anchors it and its contents digest
//     to its identifier (mayBeTakenIn).
//   - One whose revocation its issuer's key log here holds is kept as revoked,
//     whether it is recorded, received, restored or merged (recordToWrite), and
//     is not accepted. One recorded as in force before the log held it is
//     recorded as revoked at the next start (SettleCredentials).
//   - Where an event of that log that names it cannot be read, it is neither
//     written as in force nor accepted (ErrIssuersLogNotRead).
//   - A record is never replaced by one with another issuer or other contents
//     (credentialToKeep). One exception: a record whose own contents do not
//     digest to its identifier gives way to the credential whose contents do.
//   - Only a credential issued here is withdrawn (statusToKeep). One withdrawn
//     stays withdrawn, one revoked stays revoked, and a record keeps its
//     registry and issuance.
//   - The record of a credential issued here, and of any credential withdrawn,
//     is not removed on request (mayBeRemoved). One received that is marked as
//     revoked is not withdrawn by that, since only its issuer withdraws it: it
//     is removed on request, and received again as one not held
//     (receivedAndMarkedRevoked).
//   - A record that has both an anchor and the status of a received credential is
//     settled by what the logs show (SettleCredentials).
//   - A restore keeps an accepted credential that cannot be checked as
//     CredentialUnchecked, and names each one it leaves out (RestoreCredential).
//
// Each is decided here, inside the transaction that writes, on what the store
// holds then: who issued the credential, what its record says and what the
// issuer's key log anchors (issuance). A caller passes on the answer.
//
// Every statement on the credentials table is in this file. Two do not go by
// the rule: putting this database back as it was (PutBack), which brings back
// its own rows as they were, and emptying it (ResetAll). A statement on a table
// whose name is known only when it runs is behind notTheCredentialsTable.
//
// A renewed credential has other contents, so it has another identifier and is
// a record of its own beside the one it renews.

// ErrNotItsIdentifier is a received credential whose contents do not digest to
// the identifier it came under, or do not name the issuer it came from.
var ErrNotItsIdentifier = errors.New("the credential's contents are not the ones its identifier and issuer name")

// ErrAnotherCredentialHeld is a record refused because its identifier is
// already that of a credential with another issuer or other contents.
var ErrAnotherCredentialHeld = errors.New("another credential is held under that identifier")

// ErrCredentialNotHeld is a request about a credential there is no record of.
var ErrCredentialNotHeld = errors.New("no credential is held under that identifier")

// ErrCredentialNotWaiting is an answer to a credential that does not wait for
// one.
var ErrCredentialNotWaiting = errors.New("the credential does not wait to be accepted")

// ErrCredentialRecordStays is a request that would remove the record of a
// credential issued here, or change one withdrawn.
var ErrCredentialRecordStays = errors.New("the record of a credential issued here, or withdrawn, stays")

// ErrWithdrawnRecordStays is ErrCredentialRecordStays where the credential is
// withdrawn already.
var ErrWithdrawnRecordStays = fmt.Errorf("%w, since it says that the credential is withdrawn", ErrCredentialRecordStays)

// ErrCredentialNotIssuedHere is a request to withdraw a credential that no
// identity kept here issued. Only its issuer withdraws a credential; whoever
// holds it removes it.
var ErrCredentialNotIssuedHere = errors.New("the credential was not issued here, so it is removed and not withdrawn")

// ErrNotInItsIssuersLog is a received credential that names an identity kept
// here as its issuer, where that identity's key log does not anchor it.
var ErrNotInItsIssuersLog = errors.New("the credential names an identity kept here as its issuer, and that identity's key log does not hold it")

// ErrIssuersLogNotRead is a credential that is not kept or accepted now, since an
// event of its issuer's key log that names it cannot be read, and may be the one
// that revokes it.
var ErrIssuersLogNotRead = errors.New("an event of the issuer's key log that names the credential cannot be read, so whether it was withdrawn is not known")

// The statuses of a credential received from somebody: waiting for the owner to
// accept it, accepted, and accepted and brought back by a restore that could not
// check it. The last is kept to be shown: it is no status anything is granted
// on, and nothing changes it but the credential its identifier names.
const (
	CredentialPendingInbound = "pending_inbound"
	CredentialReceived       = "received"
	CredentialUnchecked      = "unchecked"
)

const credentialRevoked = "revoked"

// ReceivedCredential reports whether a status is one only a received
// credential has.
func ReceivedCredential(status string) bool {
	return status == CredentialPendingInbound || status == CredentialReceived || status == CredentialUnchecked
}

// CredentialIsKnown reports whether a record says that its identifier is a
// credential: one issued here does, and one received where its contents do.
func CredentialIsKnown(rec CredentialRecord) bool {
	if !ReceivedCredential(rec.Status) {
		return true
	}
	_, _, err := genuineCredential(rec)
	return err == nil
}

// issuance is what the store knows of who issued a credential.
type issuance struct {
	// keptHere is whether its issuer is an identity kept here: this Identity
	// Agent's own, one minted to own a machine, or one used with a contact.
	keptHere bool
	// inItsLog is whether that identity's key log anchors it, and revoked
	// whether the log anchors its revocation.
	inItsLog, revoked bool
	// unread is whether an event of that log that names it could not be read.
	unread bool
	// at is its place among what that log anchors, in order.
	at int
}

// issuersLog is what the store knows of an issuer, and of what its key log
// anchors.
type issuersLog struct {
	keptHere bool
	// at is the place of each thing the log names, where it first does.
	at map[string]int
	// revoked are those it anchors a later event of.
	revoked map[string]bool
	// unread are the events that could not be read, as they are kept.
	unread []string
}

// issuedHere is whether held is the record of a credential issued here: it says
// where it is anchored, or its issuer is kept here. A record that says it was
// received is one only where the issuer's key log anchors it too.
func (i issuance) issuedHere(held CredentialRecord) bool {
	return held.IxnSAID != "" || i.keptHere && (i.inItsLog || !ReceivedCredential(held.Status))
}

// receivedAndMarkedRevoked is whether held is a credential somebody else issued,
// marked as revoked by whoever holds it: its issuer is not kept here, and it names
// neither an anchor nor a registry, as the record of every credential issued here
// does.
func (i issuance) receivedAndMarkedRevoked(held CredentialRecord) bool {
	return held.Status == credentialRevoked && !i.keptHere &&
		held.IxnSAID == "" && held.RegistrySAID == "" && held.IssSAID == ""
}

// read adds what the next event of the key log says: the copy kept for reading
// or, where that one cannot be read, the bytes it was published as.
func (l *issuersLog) read(eventJSON, rawB64 string) {
	var event struct {
		A []json.RawMessage `json:"a"`
	}
	if json.Unmarshal([]byte(eventJSON), &event) != nil {
		published, _ := drivers.DecodeRawBytes(rawB64)
		if json.Unmarshal(published, &event) != nil {
			l.unread = append(l.unread, eventJSON+string(published))
			return
		}
	}
	if l.at == nil {
		l.at, l.revoked = map[string]int{}, map[string]bool{}
	}
	for _, a := range event.A {
		of, _, digest := EventSealIn(a)
		for _, said := range []string{of, digest} {
			if _, named := l.at[said]; !named && said != "" {
				l.at[said] = len(l.at)
			}
		}
	}
	for _, said := range LaterEventsAnchored(event.A) {
		l.revoked[said] = true
	}
}

// of is what the log says of the credential said.
func (l issuersLog) of(said string) issuance {
	at, named := l.at[said]
	return issuance{keptHere: l.keptHere, inItsLog: named, revoked: l.revoked[said], at: at,
		unread: slices.ContainsFunc(l.unread, func(event string) bool { return strings.Contains(event, said) })}
}

// EventSealIn is what a seal names: the log, the place in it as written, and the
// digest of the event there. Each is read by its exact name, and is empty where
// the seal has no text under it.
func EventSealIn(anchor json.RawMessage) (of, place, digest string) {
	var seal map[string]any
	_ = json.Unmarshal(anchor, &seal)
	of, _ = seal["i"].(string)
	place, _ = seal["s"].(string)
	digest, _ = seal["d"].(string)
	return of, place, digest
}

// LaterEventsAnchored is what each of anchors names a later event of than its
// first: a credential, by a seal that anchors its revocation, or a delegate,
// by one that approves its rotation. The place is a number as KERI writes one
// (iacrypto.ParseHexCount).
func LaterEventsAnchored(anchors []json.RawMessage) []string {
	var out []string
	for _, a := range anchors {
		of, place, digest := EventSealIn(a)
		if n, err := iacrypto.ParseHexCount(place); err == nil && n > 0 && of != "" && digest != "" {
			out = append(out, of)
		}
	}
	return out
}

// Standing reports whether a status is one a credential issued here is in force
// by. A record given none is in force too, and one of a status not named here is
// not.
func Standing(status string) bool {
	switch status {
	case "", "issued", "valid", "active":
		return true
	}
	return false
}

// withdrawnCredential reports whether a status is one of a credential that was
// in force and is not any more.
func withdrawnCredential(status string) bool {
	switch status {
	case credentialRevoked, "withdrawing", "superseded", "discarded":
		return true
	}
	return false
}

// checkedCredential is a record given for keeping, checked by itself.
type checkedCredential struct {
	CredentialRecord
	// genuine is whether its contents digest to its identifier and name its
	// issuer.
	genuine bool
}

// checkBeforeKeeping checks a record by itself, without looking at what is
// held. One with a status only a received credential has is refused unless it is
// genuine, and its schema and its holder are the ones its contents name. The
// holder stays as given where they name none.
//
// A document that is not an ACDC (a W3C credential) carries no digest to check.
// It is taken only as accepted, which is the owner handing it in, under the
// identifier it states.
func checkBeforeKeeping(rec CredentialRecord) (checkedCredential, error) {
	if rec.Format == "" {
		rec.Format = "acdc"
	}
	cred, contents, err := genuineCredential(rec)
	if ReceivedCredential(rec.Status) {
		if err != nil && !(rec.Status == CredentialReceived && isADocumentUnderItsIdentifier(rec)) {
			return checkedCredential{}, err
		}
		if err == nil {
			holder, err := HolderNamedBy(contents)
			if err != nil {
				return checkedCredential{}, err
			}
			rec.SchemaSAID, rec.AcdcJson = cred.SchemaSAID, contents
			if holder != "" {
				rec.HolderAID = holder
			}
		}
	}
	return checkedCredential{rec, err == nil}, nil
}

// checkRestored is checkBeforeKeeping for a record a backup holds. One the owner
// had accepted that cannot be checked is kept as CredentialUnchecked.
func checkRestored(rec CredentialRecord) (checkedCredential, error) {
	asked := rec.Status
	if rec.Status == CredentialUnchecked {
		rec.Status = CredentialReceived // checked again, as when it was accepted
	}
	checked, err := checkBeforeKeeping(rec)
	if errors.Is(err, ErrNotItsIdentifier) && asked != CredentialPendingInbound {
		rec.Status = CredentialUnchecked
		return checkedCredential{rec, false}, nil
	}
	return checked, err
}

// HolderNamedBy is the identifier a credential's contents make it out to, empty
// where they name none. Contents that do not digest to the identifier they state
// are ErrNotItsIdentifier, and so are contents whose holder is not written as an
// identifier, since that is not the same as none.
func HolderNamedBy(acdcJSON string) (string, error) {
	raw, err := credentialBytes(acdcJSON)
	if err != nil {
		return "", fmt.Errorf("%w: they cannot be read", ErrNotItsIdentifier)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNotItsIdentifier, err)
	}
	if cred.Recipient == "" {
		says, _ := byExactName(raw)
		attributes, _ := byExactName(says["a"])
		if holder, named := attributes["i"]; named && string(holder) != `""` {
			return "", fmt.Errorf("%w: they name a holder that is not an identifier", ErrNotItsIdentifier)
		}
	}
	return cred.Recipient, nil
}

// genuineCredential is the credential a record holds, where its contents digest
// to its identifier and name its issuer, and those contents as they are kept;
// otherwise it is ErrNotItsIdentifier.
func genuineCredential(rec CredentialRecord) (*keri.Credential, string, error) {
	raw, err := credentialBytes(rec.AcdcJson)
	if err != nil {
		return nil, "", fmt.Errorf("%w: they cannot be read", ErrNotItsIdentifier)
	}
	contents := rec.AcdcJson
	if isPlainJSON(contents) {
		contents = string(raw)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrNotItsIdentifier, err)
	}
	if cred.SAID != rec.SAID || cred.Issuer != rec.IssuerAID {
		return nil, "", ErrNotItsIdentifier
	}
	return cred, contents, nil
}

// isADocumentUnderItsIdentifier is whether a record holds a document that is
// not an ACDC, under the identifier the document states and the issuer it names.
func isADocumentUnderItsIdentifier(rec CredentialRecord) bool {
	raw, err := credentialBytes(rec.AcdcJson)
	if err != nil {
		return false
	}
	says, ok := byExactName(raw)
	if context, has := says["@context"]; !ok || !has || string(context) == "null" {
		return false
	}
	text := func(name string) (value string) {
		_ = json.Unmarshal(says[name], &value)
		return value
	}
	return !strings.HasPrefix(text("v"), "ACDC") && text("d") != "" && text("d") == rec.SAID &&
		(text("i") == "" || text("i") == rec.IssuerAID)
}

// byExactName is a JSON object's members by their names as written, each given
// once.
func byExactName(raw []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if first, err := dec.Token(); !json.Valid(raw) || err != nil || first != json.Delim('{') {
		return nil, false
	}
	says := map[string]json.RawMessage{}
	for dec.More() {
		token, _ := dec.Token()
		name, _ := token.(string)
		var value json.RawMessage
		if _, twice := says[name]; twice || dec.Decode(&value) != nil {
			return nil, false
		}
		says[name] = value
	}
	return says, true
}

// credentialToKeep is the record to write when rec is given for keeping and
// held, or nil, is what its identifier has now; write is false where what is
// held stands as it is.
func credentialToKeep(held *CredentialRecord, rec checkedCredential, by issuance) (keep CredentialRecord, write bool, err error) {
	if held == nil {
		return rec.CredentialRecord, true, nil
	}
	corrected := false
	if sameIssuer := held.IssuerAID == rec.IssuerAID; !sameIssuer || !sameContents(held.AcdcJson, rec.AcdcJson) {
		if !rec.genuine {
			return *held, false, ErrAnotherCredentialHeld
		}
		// Only one content digests to an identifier, and it names the issuer. rec
		// has it, so what is held is not the credential this identifier names.
		switch {
		case ReceivedCredential(held.Status):
			return rec.CredentialRecord, true, nil
		case !sameIssuer && withdrawnCredential(held.Status):
			return *held, false, ErrAnotherCredentialHeld
		case !sameIssuer:
			return rec.CredentialRecord, true, nil
		}
		// The issuer's record of it, with its status, registry and issuance.
		right := *held
		right.AcdcJson = rec.AcdcJson
		held, corrected = &right, true
	}
	if ReceivedCredential(rec.Status) {
		// The owner taking in by hand what waits to be accepted accepts it.
		if held.Status == CredentialPendingInbound && rec.Status == CredentialReceived {
			keep = *held
			keep.Status = CredentialReceived
			return keep, true, nil
		}
		return *held, corrected, nil
	}
	if ReceivedCredential(held.Status) {
		// The issuer's own record of a credential that had come in from
		// outside first. Of one issued elsewhere there is none.
		if !by.issuedHere(rec.CredentialRecord) {
			return *held, corrected, nil
		}
		return rec.CredentialRecord, true, nil
	}
	keep = rec.CredentialRecord
	// Where, when and to whom it was issued is settled by the first record that
	// says where it is anchored.
	keep.SchemaSAID, keep.AcdcJson = held.SchemaSAID, held.AcdcJson
	if held.IxnSAID != "" || rec.IxnSAID == "" {
		keep.HolderAID, keep.IxnSAID, keep.IssuedAt = held.HolderAID, held.IxnSAID, held.IssuedAt
	}
	if keep.RegistrySAID == "" || keep.IssSAID == "" {
		keep.RegistrySAID, keep.IssSAID = held.RegistrySAID, held.IssSAID
	}
	if withdrawnCredential(held.Status) && keep.Status != credentialRevoked {
		keep.Status = held.Status
	}
	return keep, true, nil
}

// recordToWrite is what credentialToKeep gives, with what the issuer's key log
// says of it: one whose revocation the log holds is kept as revoked, however it
// comes and whatever is held, and one that log may revoke, by an event that cannot
// be read, is written only as withdrawn. takenIn is whether it is given now, and
// not brought back from a backup that held it.
func recordToWrite(held *CredentialRecord, rec checkedCredential, by issuance, takenIn bool) (keep CredentialRecord, write bool, err error) {
	if takenIn && held != nil && ReceivedCredential(rec.Status) && held.IssuerAID == rec.IssuerAID && by.receivedAndMarkedRevoked(*held) {
		held = nil
	}
	keep, write, err = credentialToKeep(held, rec, by)
	if err == nil && write && takenIn {
		err = mayBeTakenIn(keep, rec.genuine, by)
	}
	if by.revoked {
		write = write || err == nil && keep.Status != credentialRevoked
		keep.Status = credentialRevoked
	} else if err == nil && write && by.unread && !withdrawnCredential(keep.Status) {
		return keep, false, ErrIssuersLogNotRead
	}
	return keep, write, err
}

// mayBeTakenIn is nil where a received credential may be kept: one that names an
// identity kept here as its issuer is in that identity's key log, with the
// contents its identifier names.
func mayBeTakenIn(keep CredentialRecord, genuine bool, by issuance) error {
	if ReceivedCredential(keep.Status) && by.keptHere && !(by.inItsLog && genuine) {
		return ErrNotInItsIssuersLog
	}
	return nil
}

// statusToKeep is the status held is left with when next is asked for: a
// withdrawn one, and only where it was issued here. One revoked is already
// withdrawn for good, so another withdrawn status leaves it as it is.
func statusToKeep(held CredentialRecord, next string, issuedHere bool) (string, error) {
	switch {
	case !withdrawnCredential(next):
		return held.Status, fmt.Errorf("%w: it is %s, and is not made %q", ErrCredentialRecordStays, held.Status, next)
	case !issuedHere:
		return held.Status, fmt.Errorf("%w: it is %s", ErrCredentialNotIssuedHere, held.Status)
	case held.Status == credentialRevoked:
		return held.Status, nil
	}
	return next, nil
}

// isWaiting is nil where a credential has one of the statuses an answer to it
// may find.
func isWaiting(held CredentialRecord, statuses ...string) error {
	if !slices.Contains(statuses, held.Status) {
		return fmt.Errorf("%w: it is %s", ErrCredentialNotWaiting, held.Status)
	}
	return nil
}

// mayBeAccepted is nil where the issuer's key log here holds no revocation of
// the credential, and every event of it that names the credential can be read.
func mayBeAccepted(by issuance) error {
	switch {
	case by.revoked:
		return fmt.Errorf("%w: its issuer's key log revokes it", ErrCredentialNotWaiting)
	case by.unread:
		return ErrIssuersLogNotRead
	}
	return nil
}

// mayBeRemoved is nil where a credential's record may be removed.
func mayBeRemoved(held CredentialRecord, by issuance) error {
	if by.issuedHere(held) || withdrawnCredential(held.Status) && !by.receivedAndMarkedRevoked(held) {
		stays := ErrCredentialRecordStays
		if withdrawnCredential(held.Status) {
			stays = ErrWithdrawnRecordStays
		}
		return fmt.Errorf("%w: it is %s", stays, held.Status)
	}
	return nil
}

// sameContents reports whether two records hold the same credential, whichever
// of the two forms each is kept in.
func sameContents(a, b string) bool {
	if a == b {
		return true
	}
	rawA, errA := credentialBytes(a)
	rawB, errB := credentialBytes(b)
	return errA == nil && errB == nil && bytes.Equal(rawA, rawB)
}

// credentialBytes is a credential's own bytes. A record keeps them in base64, or
// as JSON where it was taken in by hand: that may have been laid out for reading,
// so it is read without the space between its parts.
func credentialBytes(kept string) ([]byte, error) {
	if isPlainJSON(kept) {
		var closed bytes.Buffer
		err := json.Compact(&closed, []byte(kept))
		return closed.Bytes(), err
	}
	raw, err := iacrypto.DecodeBase64(kept)
	if err != nil || len(raw) == 0 {
		return nil, errors.New("not a credential's bytes")
	}
	return raw, nil
}

func isPlainJSON(kept string) bool { return strings.HasPrefix(strings.TrimSpace(kept), "{") }

// notTheCredentialsTable is nil for any table but the credentials table. A
// statement that writes to a table whose name is known only when it runs comes
// after it, so every write to a credential's record is in this file.
func notTheCredentialsTable(table string) error {
	if strings.EqualFold(table, "credentials") {
		return errors.New("the credentials table is written only by the rule for a credential's record")
	}
	return nil
}

// ── In the database ──────────────────────────────────────────────────────────

func (s *SQLiteStore) SaveCredential(record CredentialRecord) error {
	_, err := s.keepCredential(record)
	return err
}

func (s *SQLiteStore) ReceiveCredential(record CredentialRecord) (bool, error) {
	record, err := asReceived(record)
	if err != nil {
		return false, err
	}
	return s.keepCredential(record)
}

// asReceived is a record as one received is kept: waiting or accepted, and with
// nothing its issuer alone records.
func asReceived(rec CredentialRecord) (CredentialRecord, error) {
	if rec.Status != CredentialPendingInbound && rec.Status != CredentialReceived {
		return rec, fmt.Errorf("a credential is received as %s or %s, not as %q", CredentialPendingInbound, CredentialReceived, rec.Status)
	}
	rec.IxnSAID, rec.RegistrySAID, rec.IssSAID = "", "", ""
	return rec, nil
}

func (s *SQLiteStore) keepCredential(record CredentialRecord) (written bool, err error) {
	rec, err := checkBeforeKeeping(record)
	if err != nil {
		return false, err
	}
	return s.keepChecked(rec, true)
}

func (s *SQLiteStore) RestoreCredential(record CredentialRecord) (unchecked bool, err error) {
	rec, err := checkRestored(record)
	if err != nil {
		return false, err
	}
	_, err = s.keepChecked(rec, false)
	return err == nil && rec.Status == CredentialUnchecked, err
}

func (s *SQLiteStore) keepChecked(rec checkedCredential, takenIn bool) (written bool, err error) {
	err = s.changeCredentials(func(tx *sql.Tx) error {
		written, err = keepCredentialIn(tx, rec, takenIn)
		return err
	})
	if err != nil {
		return false, fmt.Errorf("failed to save credential: %w", err)
	}
	return written, nil
}

// changeCredentials runs do in one transaction that holds the write lock from
// its start, so what is read and what is written are one step.
func (s *SQLiteStore) changeCredentials(do func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := takeTheWriteLock(tx, "credentials"); err != nil {
		return err
	}
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// heldCredential is what tx finds under an identifier, or nil.
func heldCredential(tx *sql.Tx, said string) (*CredentialRecord, error) {
	held, err := scanCredentialRow(tx.QueryRow(`SELECT `+credentialCols+` FROM main.credentials WHERE said = ?`, said))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &held, nil
}

// issuanceOf is what tx knows of who issued the credential said, by issuer.
func issuanceOf(tx *sql.Tx, issuer, said string) (issuance, error) {
	log, err := issuersLogIn(tx, issuer, said)
	return log.of(said), err
}

// issuersLogIn is what tx knows of issuer, read from the events of its key log
// that name said, or from every one where said is empty. One whose copy for
// reading is not whole may name it too.
func issuersLogIn(tx *sql.Tx, issuer, said string) (by issuersLog, err error) {
	if err := tx.QueryRow(`SELECT ?1 <> '' AND ?1 IN (SELECT aid FROM main.identity
		UNION SELECT aid FROM main.machine_owner_identities
		UNION SELECT relationship_aid FROM main.contacts)`, issuer).Scan(&by.keptHere); err != nil || !by.keptHere {
		return by, err
	}
	rows, err := tx.Query(`SELECT event_json, raw_bytes_b64 FROM main.kel
		WHERE aid = ?1 AND (?2 = '' OR instr(event_json, ?2) > 0 OR event_json NOT LIKE '{%}') ORDER BY seq_num, id`, issuer, said)
	if err != nil {
		return by, err
	}
	defer rows.Close()
	for rows.Next() {
		var event, published string
		if err := rows.Scan(&event, &published); err != nil {
			return by, err
		}
		by.read(event, published)
	}
	return by, rows.Err()
}

// keepCredentialIn keeps rec by the rule (recordToWrite).
func keepCredentialIn(tx *sql.Tx, rec checkedCredential, takenIn bool) (bool, error) {
	held, err := heldCredential(tx, rec.SAID)
	if err != nil {
		return false, err
	}
	by, err := issuanceOf(tx, rec.IssuerAID, rec.SAID)
	if err != nil {
		return false, err
	}
	keep, write, err := recordToWrite(held, rec, by, takenIn)
	if err != nil || !write {
		return false, err
	}
	_, err = tx.Exec(`
		INSERT INTO main.credentials (`+credentialCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(said) DO UPDATE SET
			issuer_aid      = excluded.issuer_aid,
			holder_aid      = excluded.holder_aid,
			schema_said     = excluded.schema_said,
			acdc_json       = excluded.acdc_json,
			ixn_said        = excluded.ixn_said,
			cesr_signature  = excluded.cesr_signature,
			issued_at       = excluded.issued_at,
			status          = excluded.status,
			format          = excluded.format,
			credential_type = excluded.credential_type,
			issuer_name     = excluded.issuer_name,
			issuer_logo_url = excluded.issuer_logo_url,
			expiry_date     = excluded.expiry_date,
			raw_json        = excluded.raw_json,
			registry_said   = excluded.registry_said,
			iss_said        = excluded.iss_said`,
		keep.SAID, keep.IssuerAID, keep.HolderAID, keep.SchemaSAID,
		keep.AcdcJson, keep.IxnSAID, keep.CesrSignature, keep.IssuedAt, keep.Status,
		keep.Format, keep.CredentialType, keep.IssuerName, keep.IssuerLogoURL, keep.ExpiryDate, keep.RawJson,
		keep.RegistrySAID, keep.IssSAID,
	)
	return err == nil, err
}

// mergeCredentials brings in a backup's credentials, each by the rule every
// other record is kept by. One the rule refuses is left out and named in report;
// it does not stop the restore.
func mergeCredentials(ctx context.Context, tx *sql.Tx, report *ImportReport) error {
	rows, err := tx.QueryContext(ctx, `SELECT `+credentialCols+` FROM restored.credentials ORDER BY rowid`)
	if err != nil {
		return fmt.Errorf("read the credentials table from the backup: %w", err)
	}
	defer rows.Close()
	var backed []CredentialRecord
	for rows.Next() {
		rec, err := scanCredentialRow(rows)
		if err != nil {
			return fmt.Errorf("read the credentials table from the backup: %w", err)
		}
		backed = append(backed, rec)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read the credentials table from the backup: %w", err)
	}
	for _, given := range backed {
		rec, err := checkRestored(given)
		if err == nil {
			_, err = keepCredentialIn(tx, rec, false)
		}
		if err := report.Credentials.Note(given, rec.Status == CredentialUnchecked, err); err != nil {
			return fmt.Errorf("restore the credentials table: %w", err)
		}
	}
	return nil
}

// RestoredCredentials names the credentials of a backup that did not come back
// as they were.
type RestoredCredentials struct {
	// Unchecked were kept as CredentialUnchecked.
	Unchecked []string
	// LeftOut were waiting to be accepted and could not be checked, and
	// AnotherHeld were not brought back over what is held here under the same
	// identifier.
	LeftOut, AnotherHeld []string
	// LogNotRead were not brought back, since an event of their issuer's key log
	// here cannot be read (ErrIssuersLogNotRead).
	LogNotRead []string
}

// Note records what became of one credential, once however often it is brought
// back, and returns err where it is not one the rule gives.
func (r *RestoredCredentials) Note(rec CredentialRecord, unchecked bool, err error) error {
	list := &r.Unchecked
	switch {
	case errors.Is(err, ErrNotItsIdentifier):
		list = &r.LeftOut
	case errors.Is(err, ErrAnotherCredentialHeld):
		list = &r.AnotherHeld
	case errors.Is(err, ErrIssuersLogNotRead):
		list = &r.LogNotRead
	case err != nil || !unchecked:
		return err
	}
	if !slices.Contains(*list, rec.SAID) {
		*list = append(*list, rec.SAID)
	}
	return nil
}

// putBackCredentials brings back this database's own records as they were.
func putBackCredentials(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO main.credentials (`+credentialCols+`) SELECT `+credentialCols+` FROM restored.credentials`)
	if err != nil {
		return fmt.Errorf("restore the credentials table: %w", err)
	}
	return nil
}

// removeEveryCredential empties the credentials table, for a database that is
// put back as it was or reset.
func removeEveryCredential(ex interface {
	Exec(query string, args ...any) (sql.Result, error)
}) error {
	if _, err := ex.Exec(`DELETE FROM main.credentials`); err != nil {
		return fmt.Errorf("empty credentials: %w", err)
	}
	return nil
}

func (s *SQLiteStore) UpdateCredentialStatus(said, status string) error {
	err := s.changeCredentials(func(tx *sql.Tx) error {
		held, err := heldCredential(tx, said)
		if err != nil || held == nil {
			return err
		}
		by, err := issuanceOf(tx, held.IssuerAID, said)
		if err != nil {
			return err
		}
		next, err := statusToKeep(*held, status, by.issuedHere(*held))
		if err != nil {
			return err
		}
		return setCredentialStatus(tx, said, next)
	})
	if err != nil {
		return fmt.Errorf("failed to update credential status: %w", err)
	}
	return nil
}

func setCredentialStatus(tx *sql.Tx, said, status string) error {
	_, err := tx.Exec(`UPDATE credentials SET status = ? WHERE said = ?`, status, said)
	return err
}

// settleCredential writes what a record is settled to (SettleCredentials).
func settleCredential(tx *sql.Tx, rec CredentialRecord) error {
	_, err := tx.Exec(`UPDATE main.credentials SET status = ?, registry_said = ?, iss_said = ? WHERE said = ?`,
		rec.Status, rec.RegistrySAID, rec.IssSAID, rec.SAID)
	return err
}

func (s *SQLiteStore) AcceptCredential(said string) error {
	return s.changeCredentials(func(tx *sql.Tx) error {
		held, err := heldCredential(tx, said)
		if err != nil {
			return err
		}
		if held == nil {
			return ErrCredentialNotHeld
		}
		if err := isWaiting(*held, CredentialPendingInbound, CredentialReceived); err != nil {
			return err
		}
		by, err := issuanceOf(tx, held.IssuerAID, said)
		if err != nil {
			return err
		}
		if err := mayBeAccepted(by); err != nil {
			return err
		}
		return setCredentialStatus(tx, said, CredentialReceived)
	})
}

func (s *SQLiteStore) RejectCredential(said string) error {
	return s.removeCredential(said, CredentialPendingInbound)
}

func (s *SQLiteStore) DeleteCredential(said string) error {
	return s.removeCredential(said)
}

// removeCredential removes a credential's record where it may be removed and,
// where statuses are given, has one of them.
func (s *SQLiteStore) removeCredential(said string, statuses ...string) error {
	return s.changeCredentials(func(tx *sql.Tx) error {
		held, err := heldCredential(tx, said)
		if err != nil {
			return err
		}
		if held == nil {
			return ErrCredentialNotHeld
		}
		if len(statuses) > 0 {
			if err := isWaiting(*held, statuses...); err != nil {
				return err
			}
		}
		by, err := issuanceOf(tx, held.IssuerAID, said)
		if err != nil {
			return err
		}
		if err := mayBeRemoved(*held, by); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM credentials WHERE said = ?`, said); err != nil {
			return err
		}
		return forgetIssuerAnswer(tx, said)
	})
}

// ── In files ─────────────────────────────────────────────────────────────────

func (s *FileStore) SaveCredential(record CredentialRecord) error {
	_, err := s.keepCredential(record)
	return err
}

func (s *FileStore) ReceiveCredential(record CredentialRecord) (bool, error) {
	record, err := asReceived(record)
	if err != nil {
		return false, err
	}
	return s.keepCredential(record)
}

func (s *FileStore) keepCredential(record CredentialRecord) (written bool, err error) {
	rec, err := checkBeforeKeeping(record)
	if err != nil {
		return false, err
	}
	return s.keepChecked(rec, true)
}

func (s *FileStore) RestoreCredential(record CredentialRecord) (unchecked bool, err error) {
	rec, err := checkRestored(record)
	if err != nil {
		return false, err
	}
	_, err = s.keepChecked(rec, false)
	return err == nil && rec.Status == CredentialUnchecked, err
}

func (s *FileStore) keepChecked(rec checkedCredential, takenIn bool) (written bool, err error) {
	err = s.changeCredentials(func(creds map[string]CredentialRecord) error {
		var held *CredentialRecord
		if c, ok := creds[rec.SAID]; ok {
			held = &c
		}
		by, err := s.issuanceOf(rec.IssuerAID, rec.SAID)
		if err != nil {
			return err
		}
		keep, write, err := recordToWrite(held, rec, by, takenIn)
		if err == nil && write {
			creds[rec.SAID], written = keep, true
		}
		return err
	})
	return written && err == nil, err
}

// issuanceOf is what the files say of who issued the credential said, by issuer.
func (s *FileStore) issuanceOf(issuer, said string) (issuance, error) {
	log, err := s.issuersLog(issuer)
	return log.of(said), err
}

// issuersLog is what the files say of issuer.
func (s *FileStore) issuersLog(issuer string) (by issuersLog, err error) {
	identity, err := s.loadIdentity()
	if err != nil {
		return by, err
	}
	contacts, err := s.loadContacts()
	if err != nil {
		return by, err
	}
	by.keptHere = issuer != "" && (identity != nil && identity.AID == issuer ||
		slices.ContainsFunc(contacts, func(k ContactRecord) bool { return k.RelationshipAID == issuer }))
	if !by.keptHere {
		return by, nil
	}
	events, err := s.loadEvents()
	for _, e := range events {
		if e.AID == issuer {
			by.read(e.EventJSON, e.RawBytesB64)
		}
	}
	return by, err
}

// changeCredentials runs do on the credentials kept, under the store's lock,
// and writes what it leaves.
func (s *FileStore) changeCredentials(do func(creds map[string]CredentialRecord) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	creds, err := s.loadCredentials()
	if err != nil {
		return err
	}
	if err := do(creds); err != nil {
		return err
	}
	return s.writeJSON(s.credentialsFile(), creds)
}

func (s *FileStore) UpdateCredentialStatus(said, status string) error {
	return s.changeCredentials(func(creds map[string]CredentialRecord) error {
		c, ok := creds[said]
		if !ok {
			return nil
		}
		by, err := s.issuanceOf(c.IssuerAID, said)
		if err != nil {
			return err
		}
		next, err := statusToKeep(c, status, by.issuedHere(c))
		if err != nil {
			return err
		}
		c.Status = next
		creds[said] = c
		return nil
	})
}

func (s *FileStore) AcceptCredential(said string) error {
	return s.changeCredentials(func(creds map[string]CredentialRecord) error {
		c, ok := creds[said]
		if !ok {
			return ErrCredentialNotHeld
		}
		if err := isWaiting(c, CredentialPendingInbound, CredentialReceived); err != nil {
			return err
		}
		by, err := s.issuanceOf(c.IssuerAID, said)
		if err != nil {
			return err
		}
		if err := mayBeAccepted(by); err != nil {
			return err
		}
		c.Status = CredentialReceived
		creds[said] = c
		return nil
	})
}

func (s *FileStore) RejectCredential(said string) error {
	return s.removeCredential(said, CredentialPendingInbound)
}

func (s *FileStore) DeleteCredential(said string) error {
	return s.removeCredential(said)
}

func (s *FileStore) removeCredential(said string, statuses ...string) error {
	return s.changeCredentials(func(creds map[string]CredentialRecord) error {
		c, ok := creds[said]
		if !ok {
			return ErrCredentialNotHeld
		}
		if len(statuses) > 0 {
			if err := isWaiting(c, statuses...); err != nil {
				return err
			}
		}
		by, err := s.issuanceOf(c.IssuerAID, said)
		if err != nil {
			return err
		}
		if err := mayBeRemoved(c, by); err != nil {
			return err
		}
		delete(creds, said)
		return s.forgetIssuerAnswer(said)
	})
}
