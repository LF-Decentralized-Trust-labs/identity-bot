package store

import (
	"database/sql"
	"slices"

	"identity-agent-core/schemas"
)

// A record that says where the credential is anchored is its issuer's, and one
// whose status says it was received is a holder's. The rule for a credential's
// record never writes both into one (one_identifier_one_credential.go), and a
// record that has both is settled: its status becomes what its issuer's key log,
// its registry's log and its contents show. It is done when the server starts and
// once a restore is live. A settled record is not one of these any more, so doing
// it again finds nothing.
//
// So is a record its owner revoked while it named no registry, where the
// credential was issued in one: it names that registry again, and nothing else of
// it changes. Without it the revocation could not be written into the logs.
//
// And so is a record in force whose issuer's key log here holds the credential's
// revocation: it is recorded as revoked. The log may have come to hold it without
// the record saying so, as where a stop came between the two.
//
// So is a record that stands and names no registry, where the credential's own
// contents name one and that registry's log holds its issuing: it names that
// registry again, and nothing else of it changes. It stays as it is where a log
// holds its withdrawal, or where another has taken its place, whatever became of
// that one since.
//
// And so is a record in force whose withdrawal is still asked of the device that
// holds the key: it is recorded as withdrawing, as it was when that was asked. Any
// other record in force is left as it is.
//
// What shows nothing leaves the record as it is, to be looked at the next time.
//
// A record alone does not show that a credential stands, so none that has both is
// settled as issued. One that no log decides is not known to stand, and is recorded
// as revoked once its owner can read why (EndCredentialsNotKnown); its registry is
// put back, so that its revocation can still be written. Settling itself changes
// the record kept here: it writes nothing into a log and tells nobody.

// anIssuersMarkedReceived reports whether a record has both.
func anIssuersMarkedReceived(rec CredentialRecord) bool {
	return rec.IxnSAID != "" && ReceivedCredential(rec.Status)
}

// SettledCredentials is what settling came to.
type SettledCredentials struct {
	// To counts the records settled, by the status each was given.
	To map[string]int
	// Ended counts those among them that were in force until then.
	Ended int
	// NamedAgain counts the records that stand and name their registry again.
	NamedAgain int
	// NotKnown are those nothing shows to stand, left as they are for
	// EndCredentialsNotKnown.
	NotKnown []CredentialRecord
}

func (s *SettledCredentials) count(status string) {
	if s.To == nil {
		s.To = map[string]int{}
	}
	s.To[status]++
}

// evidence is what the store holds of a credential issued here, beside its
// issuer's key log.
type evidence struct {
	// registryLog is the credential's log in the registry it was issued in, in
	// order.
	registryLog []CredentialTELEvent
	// asked is whether its withdrawal was asked of the device that holds the key.
	asked bool
	// replaced is whether another stands in its place now (replaces).
	replaced bool
}

// registryOf is the registry a credential was issued in, empty where in none.
// known is false where neither its contents nor its record can say.
func registryOf(rec CredentialRecord) (registry string, known bool) {
	if cred, _, err := genuineCredential(rec); err == nil {
		return cred.Registry, true
	}
	return rec.RegistrySAID, rec.RegistrySAID != ""
}

// shown is what the logs and the contents of a credential show of its status.
type shown int

const (
	showsNothing shown = iota
	showsItsStatus
	// showsNotKnown is a credential that nothing shows to stand.
	showsNotKnown
)

// settled is rec as the logs and its contents show it, and what they show.
func settled(rec CredentialRecord, by issuance, has evidence) (CredentialRecord, shown) {
	registry, known := registryOf(rec)
	if !by.keptHere || !by.inItsLog || by.unread && !by.revoked {
		return rec, showsNothing
	}
	log := has.registryLog
	if registry != "" && len(log) > 0 {
		rec.RegistrySAID, rec.IssSAID = registry, log[0].SAID
	}
	if rec.Status == credentialRevoked {
		// Its owner withdrew it: only its registry is put back.
		if registry == "" || len(log) == 0 || log[0].Kind != "iss" {
			return rec, showsNothing
		}
		return rec, showsItsStatus
	}
	withdrawn := by.revoked || slices.ContainsFunc(log, func(e CredentialTELEvent) bool { return e.Kind == "rev" })
	if Standing(rec.Status) && !by.revoked && (!has.asked || registry == "") {
		// It stands: only its registry is put back.
		if registry == "" || len(log) == 0 || log[0].Kind != "iss" || withdrawn || has.replaced {
			return rec, showsNothing
		}
		return rec, showsItsStatus
	}
	switch {
	case withdrawn:
		rec.Status = credentialRevoked
	case !known:
		return rec, showsNothing
	case registry == "":
		// Its record names none afterwards either.
		rec.Status, rec.RegistrySAID, rec.IssSAID = credentialRevoked, "", ""
		return rec, showsNotKnown
	case len(log) == 0 || log[0].Kind != "iss":
		return rec, showsNothing
	case has.asked:
		rec.Status = "withdrawing"
	case has.replaced:
		rec.Status = "superseded"
	default:
		rec.Status = credentialRevoked
		return rec, showsNotKnown
	}
	return rec, showsItsStatus
}

// schemaOf is the schema a credential was issued under, as its contents name it.
func schemaOf(rec CredentialRecord) string {
	if cred, _, err := genuineCredential(rec); err == nil {
		return cred.SchemaSAID
	}
	return rec.SchemaSAID
}

// replaces reports whether other, as its issuer's key log has it, stands in rec's
// place: a grant of the same kind, issued by rec's issuer to rec's holder, which
// that log anchors after rec and which is not withdrawn. One whose own record is
// still to be settled does not count.
func replaces(other, rec CredentialRecord, its, recs issuance) bool {
	return other.SAID != rec.SAID && other.IxnSAID != "" && other.IssuerAID == rec.IssuerAID && other.HolderAID == rec.HolderAID &&
		its.inItsLog && !its.revoked && its.at > recs.at && !ReceivedCredential(other.Status) && !withdrawnCredential(other.Status) &&
		schemas.AReplacesB(schemaOf(other), schemaOf(rec))
}

// SettleCredentials settles every record there is to settle, in one transaction.
func (s *SQLiteStore) SettleCredentials() (SettledCredentials, error) {
	return s.settleCredentials(nil)
}

// EndCredentialsNotKnown records as revoked those that SettleCredentials
// returned as not known, where nothing shows them to stand now either. It is one
// transaction: all of them are, or none.
func (s *SQLiteStore) EndCredentialsNotKnown(saids []string) error {
	_, err := s.settleCredentials(saids)
	return err
}

func (s *SQLiteStore) settleCredentials(end []string) (did SettledCredentials, err error) {
	err = s.changeCredentials(func(tx *sql.Tx) (err error) {
		did, err = settleCredentialsIn(tx, end)
		return err
	})
	if err != nil {
		return SettledCredentials{}, err
	}
	return did, nil
}

// settleCredentialsIn settles the records there is something to settle by, and
// those of end where it is not known. Each issuer's key log is read once.
func settleCredentialsIn(tx *sql.Tx, end []string) (did SettledCredentials, err error) {
	// Those in force (Standing) are looked at for a revocation in the key log. One
	// revoked outside a registry has no registry's log, and is not read again at
	// every start.
	marked, err := credentialsWhere(tx, `status IN ('', 'issued', 'valid', 'active') OR ixn_said <> '' AND (status IN (?, ?, ?) OR
		status = ? AND registry_said = '' AND said IN (SELECT acdc_said FROM main.credential_tel_events))`,
		CredentialPendingInbound, CredentialReceived, CredentialUnchecked, credentialRevoked)
	if err != nil || len(marked) == 0 {
		return did, err
	}
	logs := map[string]issuersLog{}
	for _, rec := range marked {
		if _, read := logs[rec.IssuerAID]; !read {
			if logs[rec.IssuerAID], err = issuersLogIn(tx, rec.IssuerAID, ""); err != nil {
				return did, err
			}
		}
	}
	asked, err := withdrawalsAskedFor(tx)
	if err != nil {
		return did, err
	}
	by := func(rec CredentialRecord) issuance { return logs[rec.IssuerAID].of(rec.SAID) }
	// inForce is one whose record says it stands and whose issuer's key log does
	// not say otherwise.
	inForce := func(rec CredentialRecord) bool { return Standing(rec.Status) && !by(rec).revoked }
	ending := setOf(end)
	for _, rec := range marked {
		if inForce(rec) && !asked[rec.SAID] && (rec.IxnSAID == "" || rec.RegistrySAID != "") {
			continue // its registry is named, or its record says no anchor
		}
		has := evidence{asked: asked[rec.SAID]}
		if has.registryLog, err = registryLogOf(tx, rec); err != nil {
			return did, err
		}
		if inForce(rec) && len(has.registryLog) == 0 {
			continue // no registry to name again
		}
		others, err := credentialsWhere(tx, `issuer_aid = ? AND holder_aid = ?`, rec.IssuerAID, rec.HolderAID)
		if err != nil {
			return did, err
		}
		has.replaced = slices.ContainsFunc(others, func(o CredentialRecord) bool {
			its := by(o)
			if inForce(rec) {
				// Once replaced, it stays so, whatever became of what replaced it.
				o.Status, its.revoked = "issued", false
			}
			return replaces(o, rec, its, by(rec))
		})
		if now, write := did.add(rec, by(rec), has, ending); write {
			if err := settleCredential(tx, now); err != nil {
				return did, err
			}
		}
	}
	return did, nil
}

func setOf(saids []string) map[string]bool {
	set := make(map[string]bool, len(saids))
	for _, said := range saids {
		set[said] = true
	}
	return set
}

// add settles rec, and reports whether its record is to be written.
func (s *SettledCredentials) add(rec CredentialRecord, by issuance, has evidence, ending map[string]bool) (now CredentialRecord, write bool) {
	now, what := settled(rec, by, has)
	switch {
	case what == showsNothing:
		return now, false
	case what == showsNotKnown && !ending[rec.SAID]:
		s.NotKnown = append(s.NotKnown, rec)
		return now, false
	}
	if Standing(now.Status) {
		s.NamedAgain++
		return now, true
	}
	s.count(now.Status)
	if Standing(rec.Status) {
		s.Ended++
	}
	return now, true
}

// credentialsWhere is the records a condition finds.
func credentialsWhere(tx *sql.Tx, condition string, args ...any) ([]CredentialRecord, error) {
	rows, err := tx.Query(`SELECT `+credentialCols+` FROM main.credentials WHERE `+condition+` ORDER BY rowid`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CredentialRecord
	for rows.Next() {
		rec, err := scanCredentialRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// registryLogOf is rec's log in the registry it was issued in, in order.
func registryLogOf(tx *sql.Tx, rec CredentialRecord) (log []CredentialTELEvent, err error) {
	registry, _ := registryOf(rec)
	rows, err := tx.Query(`SELECT said, kind FROM main.credential_tel_events
		WHERE registry_said = ? AND acdc_said = ? ORDER BY seq`, registry, rec.SAID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ev CredentialTELEvent
		if err := rows.Scan(&ev.SAID, &ev.Kind); err != nil {
			return nil, err
		}
		log = append(log, ev)
	}
	return log, rows.Err()
}

// withdrawalsAskedFor are the credentials whose withdrawal waits for the device
// that holds the key. What waits names the one it withdraws as "revokes".
func withdrawalsAskedFor(tx *sql.Tx) (map[string]bool, error) {
	rows, err := tx.Query(`SELECT CASE WHEN json_valid(body) THEN json_extract(body, '$.revokes') END FROM main.pending_issuances`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	asked := map[string]bool{}
	for rows.Next() {
		var said sql.NullString
		if err := rows.Scan(&said); err != nil {
			return nil, err
		}
		asked[said.String] = said.Valid
	}
	return asked, rows.Err()
}

// SettleCredentials settles every record there is to settle, as the SQLite store
// does. The files hold no registry's log, so one issued in a registry is settled
// only by the key log, and no record is given its registry again.
func (s *FileStore) SettleCredentials() (SettledCredentials, error) {
	return s.settleCredentials(nil)
}

// EndCredentialsNotKnown is the SQLite store's.
func (s *FileStore) EndCredentialsNotKnown(saids []string) error {
	_, err := s.settleCredentials(saids)
	return err
}

func (s *FileStore) settleCredentials(end []string) (did SettledCredentials, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	creds, err := s.loadCredentials()
	if err != nil {
		return did, err
	}
	logs, ending := map[string]issuersLog{}, setOf(end)
	for said, rec := range creds {
		if !anIssuersMarkedReceived(rec) && !Standing(rec.Status) {
			continue
		}
		if _, read := logs[rec.IssuerAID]; !read {
			if logs[rec.IssuerAID], err = s.issuersLog(rec.IssuerAID); err != nil {
				return SettledCredentials{}, err
			}
		}
		if now, write := did.add(rec, logs[rec.IssuerAID].of(said), evidence{}, ending); write {
			creds[said] = now
		}
	}
	if len(did.To) == 0 {
		return did, nil // the file is not written again for nothing
	}
	if err := s.writeJSON(s.credentialsFile(), creds); err != nil {
		return SettledCredentials{}, err
	}
	return did, nil
}
