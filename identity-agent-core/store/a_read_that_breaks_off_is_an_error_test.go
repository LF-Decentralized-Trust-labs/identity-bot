package store

import (
	"fmt"
	"strings"
	"testing"
)

// breaksOffAtTheLastRow puts a view in the place of table, which gives every row but
// the one read last and then fails at column, as a read of a damaged page does. The
// index on order lets SQLite read the rows one by one, without sorting them first.
func breaksOffAtTheLastRow(t *testing.T, s *SQLiteStore, table, column, order, last string) {
	t.Helper()
	rows, err := s.db.Query(fmt.Sprintf(`SELECT name FROM pragma_table_info('%s')`, table))
	if err != nil {
		t.Fatal(err)
	}
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if name == column {
			// abs of the smallest integer has no answer, so SQLite fails there.
			name = fmt.Sprintf(`CASE WHEN %[1]s = '%[2]s' THEN abs(-9223372036854775807 - 1) ELSE %[3]s END AS %[3]s`, order, last, column)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil || len(columns) == 0 {
		t.Fatalf("the columns of %s: %v %v", table, columns, err)
	}
	rows.Close()
	for _, q := range []string{
		fmt.Sprintf(`ALTER TABLE %[1]s RENAME TO %[1]s_whole`, table),
		fmt.Sprintf(`CREATE INDEX read_in_order ON %s_whole(%s)`, table, order),
		fmt.Sprintf(`CREATE VIEW %[1]s AS SELECT %[2]s FROM %[1]s_whole`, table, strings.Join(columns, ", ")),
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

// A list that broke off is never given out as the whole one: whoever reads the key
// log, the contacts or the credentials would miss the newest and not know it.
func TestAReadThatBreaksOffIsAnErrorAndNotAShorterList(t *testing.T) {
	for _, c := range []struct {
		table, column, order, last string
		fill                       func(s *SQLiteStore, n int) error
		read                       func(s *SQLiteStore) (int, error)
	}{
		{"kel", "event_json", "seq_num", "2", func(s *SQLiteStore, n int) error {
			return s.SaveEvent(EventRecord{AID: "EOwn", SequenceNumber: n, EventType: "ixn", EventJSON: "{}"})
		}, func(s *SQLiteStore) (int, error) {
			got, err := s.GetEvents("EOwn")
			return len(got), err
		}},
		{"contacts", "public_key", "alias", "Contact 2", func(s *SQLiteStore, n int) error {
			return s.SaveContact(ContactRecord{AID: fmt.Sprintf("EContact%d", n), Alias: fmt.Sprintf("Contact %d", n)})
		}, func(s *SQLiteStore) (int, error) {
			got, err := s.GetContacts()
			return len(got), err
		}},
		{"credentials", "acdc_json", "issued_at", "2026-01-01", func(s *SQLiteStore, n int) error {
			return s.SaveCredential(CredentialRecord{SAID: fmt.Sprintf("ECredential%d", n), IssuedAt: fmt.Sprintf("2026-01-0%d", n+1)})
		}, func(s *SQLiteStore) (int, error) {
			got, err := s.GetCredentials()
			return len(got), err
		}},
	} {
		t.Run(c.table, func(t *testing.T) {
			s := eventStore(t)
			for n := range 3 {
				if err := c.fill(s, n); err != nil {
					t.Fatal(err)
				}
			}
			if n, err := c.read(s); err != nil || n != 3 {
				t.Fatalf("before anything is wrong: %d of 3, %v", n, err)
			}
			breaksOffAtTheLastRow(t, s, c.table, c.column, c.order, c.last)
			if n, err := c.read(s); err == nil {
				t.Errorf("the read broke off, and a list of %d was given out as the whole one", n)
			}
		})
	}
}
