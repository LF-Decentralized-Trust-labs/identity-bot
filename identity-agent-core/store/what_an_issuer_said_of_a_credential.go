package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// What an issuer's own records say of a credential received from somebody.
//
// It is kept beside the credential and not in it: the credential is what its
// contents are, and this is what was found out about it, and when. A credential
// with no answer kept has not been asked about yet.

// The answers an issuer's records give. None ("") is no answer: they could not
// be read, or do not have the credential yet.
const (
	IssuerAnswerIssued      = "issued"
	IssuerAnswerWithdrawn   = "withdrawn"
	IssuerAnswerNeverIssued = "never_issued"
)

// IssuerAnswer is what is known from the issuer of one credential.
type IssuerAnswer struct {
	CredentialSAID string `json:"credential_said"`
	// Answer is the last one the issuer's records gave, and AnsweredAt when.
	Answer     string `json:"answer"`
	AnsweredAt string `json:"answered_at,omitempty"`
	// AskedAt is when they were last asked, answered or not; Unanswered how many
	// times in a row they gave none, and Reason why the last time.
	AskedAt    string `json:"asked_at"`
	Unanswered int    `json:"unanswered,omitempty"`
	Reason     string `json:"reason,omitempty"`
	// MissingSince is when they were first found not to have the credential.
	MissingSince string `json:"missing_since,omitempty"`
}

const issuerAnswerCols = `credential_said, answer, answered_at, asked_at, unanswered, reason, missing_since`

// KeepIssuerAnswer keeps a, in place of the one before, while the credential is
// held. For one removed meanwhile nothing is kept.
func (s *SQLiteStore) KeepIssuerAnswer(a IssuerAnswer) error {
	_, err := s.db.Exec(`INSERT OR REPLACE INTO credential_issuer_answers (`+issuerAnswerCols+`)
		SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM credentials WHERE said = ?)`,
		a.CredentialSAID, a.Answer, a.AnsweredAt, a.AskedAt, a.Unanswered, a.Reason, a.MissingSince, a.CredentialSAID)
	if err != nil {
		return fmt.Errorf("keep what the issuer said of a credential: %w", err)
	}
	return nil
}

// IssuerAnswers is every answer kept, by the credential's identifier.
func (s *SQLiteStore) IssuerAnswers() (map[string]IssuerAnswer, error) {
	rows, err := s.db.Query(`SELECT ` + issuerAnswerCols + ` FROM credential_issuer_answers`)
	if err != nil {
		return nil, fmt.Errorf("read what issuers said of credentials: %w", err)
	}
	defer rows.Close()
	out := map[string]IssuerAnswer{}
	for rows.Next() {
		var a IssuerAnswer
		if err := rows.Scan(&a.CredentialSAID, &a.Answer, &a.AnsweredAt, &a.AskedAt, &a.Unanswered, &a.Reason, &a.MissingSince); err != nil {
			return nil, fmt.Errorf("read what issuers said of credentials: %w", err)
		}
		out[a.CredentialSAID] = a
	}
	return out, rows.Err()
}

// forgetIssuerAnswer removes the answer with the credential it is about.
func forgetIssuerAnswer(tx *sql.Tx, said string) error {
	_, err := tx.Exec(`DELETE FROM credential_issuer_answers WHERE credential_said = ?`, said)
	return err
}

func (s *FileStore) issuerAnswersFile() string {
	return filepath.Join(s.dir, "credential_issuer_answers.json")
}

func (s *FileStore) loadIssuerAnswers() (map[string]IssuerAnswer, error) {
	out := map[string]IssuerAnswer{}
	data, err := os.ReadFile(s.issuerAnswersFile())
	if os.IsNotExist(err) {
		return out, nil
	}
	if err == nil {
		err = json.Unmarshal(data, &out)
	}
	if err != nil {
		return nil, fmt.Errorf("read what issuers said of credentials: %w", err)
	}
	return out, nil
}

func (s *FileStore) KeepIssuerAnswer(a IssuerAnswer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	creds, err := s.loadCredentials()
	if err != nil {
		return err
	}
	if _, held := creds[a.CredentialSAID]; !held {
		return nil
	}
	all, err := s.loadIssuerAnswers()
	if err != nil {
		return err
	}
	all[a.CredentialSAID] = a
	return s.writeJSON(s.issuerAnswersFile(), all)
}

func (s *FileStore) IssuerAnswers() (map[string]IssuerAnswer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.loadIssuerAnswers()
}

// forgetIssuerAnswer removes the answer with the credential it is about. The
// caller holds the store's lock.
func (s *FileStore) forgetIssuerAnswer(said string) error {
	all, err := s.loadIssuerAnswers()
	if err != nil {
		return err
	}
	if _, kept := all[said]; !kept {
		return nil
	}
	delete(all, said)
	return s.writeJSON(s.issuerAnswersFile(), all)
}
