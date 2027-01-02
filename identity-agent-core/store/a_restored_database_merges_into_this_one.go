package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	"identity-agent-core/drivers"
	"identity-agent-core/foundingproof"
	"identity-agent-core/sqlitedb"
)

// ImportSnapshot brings the contents of a backed-up database into this one.
//
// The restore used to write the archived bytes straight over identity.db while
// this process held it open. That overwrite was the only path by which a table
// arrived — it WAS the restore for anything without a named section — so any
// table this package cannot parse, meaning anything a build on top of this
// core keeps in here, came back only if it survived intact. Replacing bytes
// under a live write-ahead log is also undefined, though in practice the log
// checkpoints back over the new file and the known tables survive, which is
// why this showed up as lost tables rather than as visible damage.
//
// The backup is migrated to this build's schema BEFORE anything is copied.
// That ordering is the whole design. Copying row by row into an already-
// migrated database means intersecting columns, and a migration that renames a
// column or adds a NOT NULL one makes that intersection wrong rather than
// merely lossy: the rename leaves the old name unmatched and the insert omits
// a column that cannot be null, so an ordinary older backup fails the restore
// with a constraint error. Migrations exist to transform data across exactly
// those changes, so the backup is brought forward by running them, and the
// copy then happens between two databases with the same schema.
//
// Everything below runs on ONE pinned connection. ATTACH is a property of a
// connection, not of a database, and database/sql hands out whichever pooled
// connection is free — so attaching on one and then querying on another is a
// coin flip that fails with "unknown database restored" as often as the pool
// happens to be warm.
//
// It is additive: a row that exists here and not in the backup stays. Restoring
// is for a machine that has lost an identity, not for winding one back, and
// silently deleting rows somebody added since the backup is the worse failure.
// Two kinds of table are the exception, both because adding would corrupt
// rather than accumulate — see copyTable. A credential's record is brought in
// by the rule every other one is kept by (one_identifier_one_credential.go).
//
// THE IDENTITY ROW IS THE ONE EXCEPTION TO "TABLES ARE COPIED". It says which
// identity this Identity Agent is, so it is written only as every first
// identity record is: behind proof that the root seed stored on this device
// makes the key the backup's own key log names for it (RecordFirstIdentity,
// the_first_identity_record_needs_proof.go). with is that seed and the kind
// of device. Where this database already holds that same identity its record
// is updated from the backup's; where it holds another the restore is
// refused; and where no seed is given, as by ImportSnapshot itself, the
// identity row is not copied. A restore gives the seed it has just stored
// (ImportSnapshotProving).
func (s *SQLiteStore) ImportSnapshot(path string) error {
	_, err := s.ImportSnapshotProving(path, SeedAndKind{})
	return err
}

// ImportReport says what a restore did that a person should be told about.
type ImportReport struct {
	// ContactLogsKept is how many contact logs the backup held that were NOT
	// restored, because this database already holds a verified log for that
	// contact which the backup's does not carry on from (an older log, a fork,
	// or one that is not verified). The held log stays.
	ContactLogsKept int
	// Credentials names the backup's credentials that did not come back as they
	// were.
	Credentials RestoredCredentials
}

// ImportSnapshotReport is ImportSnapshot, and also reports what it kept.
func (s *SQLiteStore) ImportSnapshotReport(path string) (ImportReport, error) {
	return s.ImportSnapshotProving(path, SeedAndKind{})
}

// ImportSnapshotProving is ImportSnapshotReport that also brings the backup's
// identity record, where with, the root seed stored on this device and its
// kind, proves it (mergeTheIdentityRow).
func (s *SQLiteStore) ImportSnapshotProving(path string, with SeedAndKind) (ImportReport, error) {
	var report ImportReport
	return report, s.importSnapshot(path, with, &report, false)
}

// importSnapshot copies a backed-up database into this one. A restore copies
// only the exchanges that ended: an exchange still live in the backup belongs
// to the machine the backup was made on, and copied here it would replace this
// machine's own (one exchange is live at a time). A put-back (everyRow) is
// this machine's own database as it was, and copies every row.
func (s *SQLiteStore) importSnapshot(path string, with SeedAndKind, report *ImportReport, everyRow bool) error {
	// A restore brings an identity with it, and a machine being founded takes
	// no identity but the one its founding commits.
	if _, err := s.LiveFoundingExchange(); err == nil && !everyRow {
		return ErrBeingFounded
	}
	// Safe to have been done already: migrations skip versions the file has,
	// and the two refusals below are pure checks. The restore runs this in its
	// preflight so that a backup which cannot be used is refused before
	// anything is written, and calling it again here keeps ImportSnapshot
	// correct for any other caller.
	if err := PrepareSnapshotForImport(path); err != nil {
		return err
	}

	ctx := context.Background()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("prepare the restore: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "ATTACH DATABASE ? AS restored", path); err != nil {
		return fmt.Errorf("open the backed-up database: %w", err)
	}
	defer conn.ExecContext(ctx, "DETACH DATABASE restored")

	objects, err := objectsIn(ctx, conn, "restored")
	if err != nil {
		return err
	}
	var virtual, ordinary []object
	for _, o := range objects {
		switch {
		case o.kind != "table":
		case o.virtual:
			virtual = append(virtual, o)
		default:
			ordinary = append(ordinary, o)
		}
	}
	if len(ordinary) == 0 && len(virtual) == 0 {
		return fmt.Errorf("the backed-up database has no tables in it")
	}

	// Which tables belong to a virtual table, established by building each
	// virtual table in a scratch database and seeing what appears beside it.
	//
	// These cannot be told apart by name. A virtual table stores itself in
	// several ordinary-looking tables, and guessing which they are from a name
	// prefix silently swallows any real table that happens to share it — with
	// a virtual table `notes`, a downstream table `notes_archive` is not a
	// shadow of it, and treating it as one loses it completely. Asking SQLite
	// to create the thing and observing the result cannot be wrong about it.
	shadow, err := shadowTablesOf(virtual)
	if err != nil {
		return err
	}

	// Foreign keys go off for the duration: tables are copied in whatever
	// order sqlite_master lists them, so a child row can legitimately arrive
	// before its parent. This must happen before the transaction opens —
	// SQLite ignores the pragma inside one. It goes back on either way.
	// Put back what this connection had, rather than switching enforcement on.
	// NewSQLiteStore sets its pragmas with db.Exec, which reaches whichever
	// single pooled connection served it, so foreign_keys is already on for
	// some connections and off for others. Ending with an unconditional ON
	// newly enables it on a connection that did not have it, and afterwards
	// whether a write is checked depends on which connection the pool hands
	// out.
	var hadForeignKeys int
	if err := conn.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&hadForeignKeys); err != nil {
		return fmt.Errorf("prepare the restore: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		return fmt.Errorf("prepare the restore: %w", err)
	}
	defer conn.ExecContext(ctx, fmt.Sprintf("PRAGMA foreign_keys=%d", hadForeignKeys))

	if everyRow {
		// What a put-back deletes is overwritten, not left in free space.
		var hadSecure int
		if err := conn.QueryRowContext(ctx, "PRAGMA secure_delete").Scan(&hadSecure); err != nil {
			return fmt.Errorf("prepare the put-back: %w", err)
		}
		if _, err := conn.ExecContext(ctx, "PRAGMA secure_delete=ON"); err != nil {
			return fmt.Errorf("prepare the put-back: %w", err)
		}
		defer conn.ExecContext(ctx, fmt.Sprintf("PRAGMA secure_delete=%d", hadSecure))
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("prepare the restore: %w", err)
	}
	defer tx.Rollback()
	// The write lock first, before the transaction reads the tables it will
	// change: a transaction that reads first and writes later is refused at
	// its first write, at once and without waiting, when another connection
	// has committed in between (see takeTheWriteLock).
	if err := takeTheWriteLock(tx, identityTable); err != nil {
		return fmt.Errorf("prepare the restore: %w", err)
	}
	if everyRow {
		// A put-back: what is here goes in the same transaction the snapshot
		// comes in by.
		if err := emptyEveryTable(ctx, conn, tx); err != nil {
			return err
		}
	}

	// Virtual tables first: creating one creates the tables it stores itself
	// in, which the copy below then fills. Creating those directly instead
	// makes the real CREATE VIRTUAL TABLE fail with "shadow table already
	// exists", which used to abort the entire restore.
	for _, o := range virtual {
		if err := createIfAbsent(ctx, tx, conn, o); err != nil {
			return err
		}
	}
	for _, o := range ordinary {
		if err := createIfAbsent(ctx, tx, conn, o); err != nil {
			return err
		}
	}
	// Indexes, triggers and views once their tables exist and BEFORE the rows
	// arrive. These are separate rows in sqlite_master, so copying only tables
	// left a restored database without them — and a dropped UNIQUE index is
	// not cosmetic, it silently starts accepting duplicates. They go in first
	// because the copy below asks whether a table has anything to match rows
	// on, and a unique index is one of the answers.
	for _, o := range objects {
		if o.kind == "table" || o.ddl == "" {
			continue
		}
		if err := execOneStatementTx(ctx, tx, o.ddl, o.name); err != nil &&
			!strings.Contains(err.Error(), "already exists") {
			return fmt.Errorf("recreate %s %s: %w", o.kind, o.name, err)
		}
	}

	for _, o := range ordinary {
		if o.name == "contact_kels" {
			kept, err := mergeContactKELs(ctx, tx)
			if err != nil {
				return err
			}
			report.ContactLogsKept = kept
			continue
		}
		if o.name == "machine_owner_identities" || o.name == "owner_log_reservations" {
			continue // merged by mergeOwnerLogs, with the logs they describe
		}
		if o.name == "founding_exchanges" && !everyRow {
			if err := copyEndedExchanges(ctx, tx, conn); err != nil {
				return err
			}
			continue
		}
		if o.name == identityTable {
			continue // written by mergeTheIdentityRow, behind its proof
		}
		if o.name == "credentials" {
			continue // brought in last, by what the key logs say
		}
		if err := copyTable(ctx, tx, conn, o.name, shadow[o.name]); err != nil {
			return err
		}
	}
	if err := mergeContactLogs(ctx, tx); err != nil {
		return err
	}
	if err := mergeOwnerLogs(ctx, tx); err != nil {
		return err
	}
	// After the key logs are in: the proof reads the backup's own log.
	if err := mergeTheIdentityRow(ctx, tx, with); err != nil {
		return err
	}
	// After the identity and every key log: they say who issued a credential and
	// whether it is revoked.
	bringIn := func() error { return mergeCredentials(ctx, tx, report) }
	if everyRow {
		bringIn = func() error { return putBackCredentials(ctx, tx) }
	}
	if err := bringIn(); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit the restore: %w", err)
	}
	return nil
}

// PrepareSnapshotForImport runs this build's migrations against a backup and
// refuses one that cannot be used.
//
// It MUTATES the file at path, which is why the restore writes the archive's
// database section to a working copy rather than pointing this at anything it
// wants to keep.
//
// Separate from ImportSnapshot so that it can run in a preflight. Everything
// that makes a backup unusable rather than merely old is decided here — too
// new for this build, not an identity database, a migration that will not
// apply — and deciding it early is what lets the restore refuse before it has
// written anything. Idempotent: running it twice on the same file is a check
// and then a no-op.
func PrepareSnapshotForImport(path string) error {
	db, err := sql.Open("sqlite", sqlitedb.URI(path))
	if err != nil {
		return fmt.Errorf("open the backed-up database: %w", err)
	}
	defer db.Close()

	// Rolling the journal into the file itself means closing this leaves one
	// self-contained file, which is what the copy below expects to attach.
	if _, err := db.Exec("PRAGMA journal_mode=DELETE"); err != nil {
		return fmt.Errorf("open the backed-up database: %w", err)
	}

	// Every identity database has this table — it is created when the store is
	// opened, before anything else can happen. Its absence means this is not
	// one, and merging an unrelated database into the identity store wholesale
	// is not something to do quietly.
	var present string
	if err := db.QueryRow(
		`SELECT name FROM sqlite_master
		  WHERE type='table' AND name='identity_schema_migrations'`).Scan(&present); err != nil {
		return fmt.Errorf(
			"this backup does not look like an identity database — " +
				"it has no schema history in it")
	}

	var theirs int
	if err := db.QueryRow(
		`SELECT COALESCE(MAX(version), 0) FROM identity_schema_migrations`).Scan(&theirs); err != nil {
		return fmt.Errorf("read the backup's schema history: %w", err)
	}
	if newest := newestKnownMigration(); theirs > newest {
		return fmt.Errorf(
			"%w (it expects database version %d, this build understands %d) — "+
				"update the software and run the recovery again", ErrNewerBackup, theirs, newest)
	}
	// Migrations can land out of order (see everyUnrecordedMigrationRunsFrom),
	// so a backup no newer than this build by its highest number can still have
	// run one this build has never heard of. It is newer all the same.
	if unknown, err := unknownMigrationIn(db); err != nil {
		return fmt.Errorf("read the backup's schema history: %w", err)
	} else if unknown != 0 {
		return fmt.Errorf(
			"%w (it ran database migration %d, which this build does not have) — "+
				"update the software and run the recovery again", ErrNewerBackup, unknown)
	}

	// Bring it forward. This is where a renamed column is renamed and a new
	// NOT NULL column gets its default, so that the copy afterwards is between
	// two identical schemas rather than an intersection of two different ones.
	if err := ApplyIdentityMigrations(db); err != nil {
		return fmt.Errorf("bring the backup up to this version: %w", err)
	}
	// A backup made before this key design holds keys this build never
	// reads, and is refused whole rather than restored to fail row by row.
	if earlier, err := earlierSchemeRowsIn(db, "main"); err != nil {
		return err
	} else if len(earlier) > 0 {
		return fmt.Errorf("%w: this backup was made before the key design this build runs "+
			"(ADR-089 Amendment 1), and holds %s, which this build does not read",
			ErrStateFromBeforeThisKeyDesign, strings.Join(earlier, " and "))
	}
	return nil
}

type object struct {
	kind, name, ddl string
	virtual         bool
}

func objectsIn(ctx context.Context, conn *sql.Conn, schema string) ([]object, error) {
	// rootpage is 0 for a virtual table and non-zero for a real one. Searching
	// the DDL text for "CREATE VIRTUAL TABLE" instead misreads any ordinary
	// table that merely mentions it — in a default value, a check constraint
	// or a comment — and a table classified virtual is never copied, so its
	// schema arrives and its rows do not.
	rows, err := conn.QueryContext(ctx, fmt.Sprintf(
		`SELECT type, name, COALESCE(sql, ''), rootpage = 0
		   FROM %s.sqlite_master WHERE name NOT LIKE 'sqlite_%%'`, schema))
	if err != nil {
		return nil, fmt.Errorf("read what the backup contains: %w", err)
	}
	defer rows.Close()
	var out []object
	for rows.Next() {
		var o object
		if err := rows.Scan(&o.kind, &o.name, &o.ddl, &o.virtual); err != nil {
			return nil, fmt.Errorf("read what the backup contains: %w", err)
		}
		// Never carried: this is bookkeeping about which migrations have run,
		// and it describes the database it came from rather than this one.
		//
		// It is belt and braces rather than load-bearing, and worth saying so:
		// the backup has just been migrated to this build's version, so the two
		// tables now agree and copying it would change nothing. It earns its
		// place only if that ever stops being true — which is exactly the
		// condition under which copying it wedges the schema permanently.
		if o.name == "identity_schema_migrations" {
			continue
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// shadowTablesOf reports the tables SQLite creates to store a virtual table in.
func shadowTablesOf(virtual []object) (map[string]bool, error) {
	shadow := map[string]bool{}
	if len(virtual) == 0 {
		return shadow, nil
	}
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, fmt.Errorf("inspect the backup's tables: %w", err)
	}
	defer db.Close()

	// Pinned, because every connection to ":memory:" is a SEPARATE empty
	// database. Creating the virtual table on one pooled connection and then
	// listing tables on another reports nothing, silently — and a silently
	// empty shadow map merges those tables row by row, which is what corrupts
	// the index. Sequential use happens to reuse one idle connection today;
	// nothing holds it there.
	probe, err := db.Conn(context.Background())
	if err != nil {
		return nil, fmt.Errorf("inspect the backup's tables: %w", err)
	}
	defer probe.Close()

	for _, v := range virtual {
		before, err := tableNamesIn(probe)
		if err != nil {
			return nil, err
		}
		if err := execOneStatement(context.Background(), probe, v.ddl, v.name); err != nil {
			// A module this build does not have. The virtual table will fail
			// to create during the restore too, and that error is the one
			// worth reporting; nothing is assumed about its tables here.
			continue
		}
		after, err := tableNamesIn(probe)
		if err != nil {
			return nil, err
		}
		for name := range after {
			if !before[name] && name != v.name {
				shadow[name] = true
			}
		}
	}
	return shadow, nil
}

func tableNamesIn(conn *sql.Conn) (map[string]bool, error) {
	rows, err := conn.QueryContext(context.Background(),
		`SELECT name FROM sqlite_master WHERE type='table'`)
	if err != nil {
		return nil, fmt.Errorf("inspect the backup's tables: %w", err)
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("inspect the backup's tables: %w", err)
		}
		names[n] = true
	}
	return names, rows.Err()
}

// execOneStatement runs schema text from the backup, and only if it is one
// statement.
//
// sqlite_master.sql is free text. It is normally exactly what SQLite recorded
// when the object was created, but PRAGMA writable_schema lets it be anything,
// and this code hands it to Exec against the live identity database. The
// previous restore wrote bytes over a file; this one executes the artifact's
// schema, which is a surface that did not exist before. A second statement
// smuggled in behind a semicolon runs with the same access the restore has.
//
// The archive is opened with the owner's own key, so this is not a remote
// attack — it is containment for an artifact that has been off this machine.
// Refusing anything that is not a single statement creating the object
// sqlite_master says it is costs nothing legitimate.
func execOneStatement(ctx context.Context, conn *sql.Conn, ddl, name string) error {
	if !isOneStatement(ddl) {
		return fmt.Errorf(
			"the backup's definition of %q carries more than one statement", name)
	}
	_, err := conn.ExecContext(ctx, ddl)
	return err
}

func execOneStatementTx(ctx context.Context, tx *sql.Tx, ddl, name string) error {
	if !isOneStatement(ddl) {
		return fmt.Errorf(
			"the backup's definition of %q carries more than one statement", name)
	}
	_, err := tx.ExecContext(ctx, ddl)
	return err
}

// isOneStatement reports whether ddl contains a single statement, ignoring
// semicolons inside string literals, identifiers and comments.
func isOneStatement(ddl string) bool {
	rest := strings.TrimSpace(ddl)
	for i := 0; i < len(rest); i++ {
		switch rest[i] {
		case '\'', '"', '`':
			quote := rest[i]
			i++
			for i < len(rest) && rest[i] != quote {
				i++
			}
		case '[':
			for i < len(rest) && rest[i] != ']' {
				i++
			}
		case '-':
			if i+1 < len(rest) && rest[i+1] == '-' {
				for i < len(rest) && rest[i] != '\n' {
					i++
				}
			}
		case '/':
			if i+1 < len(rest) && rest[i+1] == '*' {
				i += 2
				for i+1 < len(rest) && !(rest[i] == '*' && rest[i+1] == '/') {
					i++
				}
				i++
			}
		case ';':
			// Trailing semicolons are fine; anything after one is not.
			return strings.TrimSpace(rest[i+1:]) == ""
		}
	}
	return true
}

func createIfAbsent(ctx context.Context, tx *sql.Tx, conn *sql.Conn, o object) error {
	live, err := columnsOn(ctx, conn, "main", o.name)
	if err != nil {
		return err
	}
	if len(live) > 0 || strings.TrimSpace(o.ddl) == "" {
		return nil
	}
	if err := execOneStatementTx(ctx, tx, o.ddl, o.name); err != nil {
		return fmt.Errorf("recreate %s from the backup: %w", o.name, err)
	}
	return nil
}

// copyEndedExchanges copies the backup's exchanges that ended, and none that
// this database already holds.
func copyEndedExchanges(ctx context.Context, tx *sql.Tx, conn *sql.Conn) error {
	live, err := columnsOn(ctx, conn, "main", "founding_exchanges")
	if err != nil {
		return err
	}
	backed, err := columnsOn(ctx, conn, "restored", "founding_exchanges")
	if err != nil {
		return err
	}
	cols := strings.Join(sharedColumns(backed, live), ", ")
	if cols == "" {
		return nil
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(`INSERT OR IGNORE INTO main.founding_exchanges (%s)
		SELECT %s FROM restored.founding_exchanges WHERE live IS NULL`, cols, cols)); err != nil {
		return fmt.Errorf("restore the founding_exchanges table: %w", err)
	}
	return nil
}

func copyTable(ctx context.Context, tx *sql.Tx, conn *sql.Conn, name string, isShadow bool) error {
	// Never the identity row: it has one writer (mergeTheIdentityRow).
	if name == identityTable {
		return fmt.Errorf("the identity table is not copied; it is written only behind its proof")
	}
	if err := notTheCredentialsTable(name); err != nil {
		return err
	}
	live, err := columnsOn(ctx, conn, "main", name)
	if err != nil {
		return err
	}
	if len(live) == 0 {
		return nil // creation was skipped: the backup carried no usable DDL
	}
	backed, err := columnsOn(ctx, conn, "restored", name)
	if err != nil {
		return err
	}
	// Two watcher tables are not merged by the generic rule, and why matters:
	//
	// watcher_alert_ack is keyed by an alert's row number, which means nothing
	// outside the database that issued it, so copying it attaches one machine's
	// "seen" to a different alert here. It is carried inside mergeDuplicityAlerts,
	// matched on the alert's identity instead.
	//
	// watcher_contact_check is the newest check of each identity and is
	// replaceable, so it is only filled where this database has none. Replacing
	// would let an older backup's "confirmed" overwrite a local duplicity verdict
	// whose alert is still open.
	if name == "watcher_alert_ack" {
		return nil
	}
	if name == "watcher_contact_check" {
		cols := strings.Join(sharedColumns(backed, live), ", ")
		if cols == "" {
			return nil
		}
		_, err := tx.ExecContext(ctx, fmt.Sprintf(
			`INSERT OR IGNORE INTO main.watcher_contact_check (%s) SELECT %s FROM restored.watcher_contact_check`, cols, cols))
		if err != nil {
			return fmt.Errorf("restore the watcher_contact_check table: %w", err)
		}
		return nil
	}
	shared := sharedColumns(backed, live)
	if len(shared) == 0 {
		return nil
	}

	// Two kinds of table are replaced rather than added to, and in both cases
	// adding produces something wrong rather than something merely bigger.
	//
	// A table with no primary key and no unique index gives INSERT OR REPLACE
	// nothing to conflict on, so every restore appends another copy of every
	// row. Four tables here are declared that way, and profile and endpoint
	// have no parsed section either — so the local placeholder stayed at the
	// lower rowid and the restored row sat unreachable behind it, which reads
	// exactly like a backup that contained no profile.
	//
	// A table storing a virtual table holds an internal structure keyed by
	// row ids that mean nothing outside it. Merging two of them by row id
	// interleaves two unrelated indexes, and the result passes an integrity
	// check while having quietly lost entries from both.
	wholesale := isShadow
	if !wholesale && singleRowCoreTables[name] {
		wholesale, err = hasNothingToMatchRowsOn(ctx, conn, name)
		if err != nil {
			return err
		}
	}
	if wholesale {
		// Only when the backup actually has something to put back. Clearing a
		// table the backup left empty deletes what is here and restores
		// nothing — and for profile and endpoint there is no parsed section to
		// repair it afterwards, so an ordinary restore from a machine that
		// never set a profile would wipe the local one.
		var incoming int
		if err := tx.QueryRowContext(ctx, fmt.Sprintf(
			`SELECT COUNT(*) FROM restored."%s"`, name)).Scan(&incoming); err != nil {
			return fmt.Errorf("read the %s table from the backup: %w", name, err)
		}
		if incoming == 0 {
			return nil
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(`DELETE FROM main."%s"`, name)); err != nil {
			return fmt.Errorf("clear the %s table before restoring it: %w", name, err)
		}
	}

	// A table whose only key is a counter (INTEGER PRIMARY KEY, usually
	// AUTOINCREMENT) is merged without that counter. The backup's row 7 and
	// this database's row 7 are different rows that share a number, and
	// INSERT OR REPLACE would delete the local one. Leaving the counter out
	// gives each incoming row a fresh number and lets REPLACE conflict only on
	// what identifies the row, a unique index. Only done where such an index
	// exists: without one the counter may itself be the row's identity (a
	// downstream table keyed by a number that means something), and dropping
	// it would duplicate rows on every restore.
	if counter, err := rowCounterOf(ctx, conn, name); err != nil {
		return err
	} else if counter != "" && hasNaturalIdentity(ctx, conn, name) {
		kept := shared[:0:0]
		for _, c := range shared {
			if c != `"`+counter+`"` {
				kept = append(kept, c)
			}
		}
		if len(kept) > 0 {
			shared = kept
		}
	}

	cols := strings.Join(shared, ", ")
	switch name {
	case "duplicity_alerts":
		return mergeDuplicityAlerts(ctx, tx, shared)
	case "contacts":
		return mergeContacts(ctx, tx, cols)
	case "key_draws":
		// A union: a draw recorded on either side stays recorded.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(
			`INSERT OR IGNORE INTO main.key_draws (%s) SELECT %s FROM restored.key_draws`, cols, cols)); err != nil {
			return fmt.Errorf("restore the key_draws table: %w", err)
		}
		return nil
	case "owner_rotation_signatures":
		// A union: a rotation this device signed from an establishment event
		// stays one it signed, whichever side recorded it, and a row already
		// here is never replaced by the backup's.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(
			`INSERT OR IGNORE INTO main.owner_rotation_signatures (%s) SELECT %s FROM restored.owner_rotation_signatures`, cols, cols)); err != nil {
			return fmt.Errorf("restore the owner_rotation_signatures table: %w", err)
		}
		return nil
	case "credential_issuer_answers":
		// Only for a credential nothing is known of here: what this device was
		// told is at least as new. An older "issued" says so by its own time.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf(
			`INSERT OR IGNORE INTO main.credential_issuer_answers (%s) SELECT %s FROM restored.credential_issuer_answers`, cols, cols)); err != nil {
			return fmt.Errorf("restore the credential_issuer_answers table: %w", err)
		}
		return nil
	case "relationship_counters":
		// A counter never goes back: the higher of the two stands, so a
		// restore in place cannot hand out an index a second time.
		if _, err := tx.ExecContext(ctx, `INSERT INTO main.relationship_counters (namespace, next_index)
			SELECT namespace, next_index FROM restored.relationship_counters WHERE true
			ON CONFLICT(namespace) DO UPDATE SET next_index = MAX(next_index, excluded.next_index)`); err != nil {
			return fmt.Errorf("restore the relationship_counters table: %w", err)
		}
		return nil
	}
	// An owner identity's key log is not replaced event by event: a backup's
	// event at a place this device has since signed another at would leave a
	// log made of two. Those logs are merged whole, by mergeOwnerLogs. So is
	// the log of our own identifier with a contact, by mergeContactLogs.
	//
	// Nor is the key log of the identity this database already holds taken
	// from a backup at all (a restore in place). What this device holds of
	// its own identity was added event by event under its own rule, and is
	// at least as new as any backup of it. A backup's rows are whatever its
	// writer put there, and taking them would let a backup put an event into
	// this identity's log that no route here would have added. Where the
	// identity has moved on elsewhere, the restore reads that from its
	// witnesses, and adds it through the store like any other event.
	except := ""
	if name == "kel" {
		except = ` WHERE aid NOT IN (SELECT aid FROM restored.machine_owner_identities
			UNION SELECT aid FROM main.machine_owner_identities
			UNION SELECT aid FROM main.identity
			UNION SELECT relationship_aid FROM restored.contacts
			UNION SELECT relationship_aid FROM main.contacts)`
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(
		`INSERT OR REPLACE INTO main."%s" (%s) SELECT %s FROM restored."%s"`+except,
		name, cols, cols, name)); err != nil {
		return fmt.Errorf("restore the %s table: %w", name, err)
	}
	return nil
}

// singleRowCoreTables are the tables of this schema that hold exactly one row
// and are declared with no primary key.
//
// Only these are cleared before copying. A downstream table with no primary
// key is left additive even though restoring it twice duplicates its rows,
// because this core cannot know what such a table is for — an append-only log
// or an audit trail written on this machine since the backup would be deleted,
// and duplicating rows is recoverable in a way that deleting them is not. It
// is the same reason the sweep carries files it does not recognise.
var singleRowCoreTables = map[string]bool{
	"profile": true, "settings": true, "endpoint": true,
}

// identityTable is the table that says which identity this Identity Agent is.
const identityTable = "identity"

// mergeTheIdentityRow brings the backup's identity record into this database
// as a first identity record is always written: behind proof that the root
// seed stored here makes the key the backup's own key log names.
//
//   - The backup holds no identity record: nothing is written.
//   - This database holds that same identity (a restore in place): its
//     record stands, and nothing of the backup's is written over it.
//   - This database holds another identity: the restore is refused.
//   - This database holds none: the backup's key log for the identity is
//     checked with the stored seed (foundingproof.Check), and the record is
//     written from what that proves. A log the seed does not make the key of
//     refuses the whole restore, which is rolled back. With no seed given the
//     row is not copied.
func mergeTheIdentityRow(ctx context.Context, tx *sql.Tx, with SeedAndKind) error {
	var row IdentityState
	err := tx.QueryRowContext(ctx, `SELECT aid, public_key, next_key_digest, created, event_count,
		        derivation_index, key_generation, handed_over, founding_salt
		   FROM restored.identity ORDER BY rowid LIMIT 1`).
		Scan(&row.AID, &row.PublicKey, &row.NextKeyDigest, &row.Created, &row.EventCount,
			&row.DerivationIndex, &row.KeyGeneration, &row.HandedOver, &row.FoundingSalt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the identity record from the backup: %w", err)
	}
	if row.AID == "" {
		return nil
	}
	held, err := heldIdentifier(tx)
	if err != nil {
		return err
	}
	if held != "" {
		if held != row.AID {
			return fmt.Errorf("%w: it holds %s, and the backup is of %s", ErrIdentifierMayNotChange, held, row.AID)
		}
		// A restore in place: the record this database holds stands. It was
		// written behind proof and moved on with the identity's own events,
		// and a backup's row is only what its writer says of the identity.
		return nil
	}
	if len(with.Seed) == 0 {
		log.Printf("[store] the backup's identity record was not copied: no root seed was given to prove it with")
		return nil
	}
	rows, err := tx.QueryContext(ctx, `SELECT aid, seq_num, event_type, event_json, public_key, next_key_digest,
		        timestamp, cesr_signature, raw_bytes_b64, signatures, unsigned_at_upgrade
		   FROM restored.kel WHERE aid = ? ORDER BY seq_num ASC`, row.AID)
	if err != nil {
		return fmt.Errorf("read the backup's key log of %s: %w", row.AID, err)
	}
	events, err := scanEvents(rows)
	rows.Close()
	if err != nil {
		return fmt.Errorf("read the backup's key log of %s: %w", row.AID, err)
	}
	signed, err := SignedLogOf(events)
	if err != nil {
		return fmt.Errorf("%w: the backup's key log of %s cannot be checked: %v",
			foundingproof.ErrSeedDoesNotMakeThisKey, row.AID, err)
	}
	proof, err := foundingproof.Check(foundingproof.Inputs{Kind: with.Kind, Seed: with.Seed, AID: row.AID,
		Log: signed, Index: row.DerivationIndex, Salt: row.FoundingSalt, HandOver: with.HandOver})
	if err != nil {
		return err
	}
	return recordFirstIdentity(tx, row, proof)
}

// hasNothingToMatchRowsOn reports whether a table has no primary key and no
// unique index, so that inserting is the only outcome INSERT OR REPLACE can
// produce.
func hasNothingToMatchRowsOn(ctx context.Context, conn *sql.Conn, table string) (bool, error) {
	rows, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA main.table_info("%s")`, table))
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", table, err)
	}
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notNull   int
			dflt      any
			pk        int
		)
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			rows.Close()
			return false, fmt.Errorf("inspect %s: %w", table, err)
		}
		if pk > 0 {
			rows.Close()
			return false, nil
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return false, err
	}

	idx, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA main.index_list("%s")`, table))
	if err != nil {
		return false, fmt.Errorf("inspect %s: %w", table, err)
	}
	defer idx.Close()
	for idx.Next() {
		var (
			seq          int
			name, origin string
			unique       int
			partial      int
		)
		if err := idx.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			return false, fmt.Errorf("inspect %s: %w", table, err)
		}
		if unique == 1 && partial == 0 {
			return false, nil
		}
	}
	return true, idx.Err()
}

// unknownMigrationIn returns a migration number, from
// everyUnrecordedMigrationRunsFrom up, that db records as run and this build
// does not list, or 0 when there is none.
func unknownMigrationIn(db *sql.DB) (int, error) {
	recorded, err := identityRecordedVersions(db)
	if err != nil {
		return 0, err
	}
	return unknownAmong(recorded), nil
}

// unknownAmong is unknownMigrationIn for the numbers a database records. The
// newest migration this build lists is itself from that number up, so every
// number above it is among them.
func unknownAmong(recorded map[int]bool) int {
	known := map[int]bool{}
	for _, m := range identityMigrations {
		known[m.Version] = true
	}
	unknown := 0
	for v := range recorded {
		if v >= everyUnrecordedMigrationRunsFrom && !known[v] && (unknown == 0 || v < unknown) {
			unknown = v
		}
	}
	return unknown
}

func newestKnownMigration() int {
	newest := 0
	for _, m := range identityMigrations {
		if m.Version > newest {
			newest = m.Version
		}
	}
	return newest
}

func columnsOn(ctx context.Context, conn *sql.Conn, schema, table string) ([]string, error) {
	rows, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA %s.table_info("%s")`, schema, table))
	if err != nil {
		return nil, fmt.Errorf("inspect %s.%s: %w", schema, table, err)
	}
	defer rows.Close()
	var cols []string
	for rows.Next() {
		var (
			cid        int
			name, typ  string
			notNull    int
			dflt       any
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &primaryKey); err != nil {
			return nil, fmt.Errorf("inspect %s.%s: %w", schema, table, err)
		}
		cols = append(cols, name)
	}
	return cols, rows.Err()
}

// rowCounterOf returns the column that is this table's whole primary key and
// is an alias for its rowid (INTEGER PRIMARY KEY), or "" if there is none.
// Its values say nothing about the row, so a merge must not match on them.
func rowCounterOf(ctx context.Context, conn *sql.Conn, table string) (string, error) {
	rows, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA main.table_info("%s")`, table))
	if err != nil {
		return "", fmt.Errorf("inspect %s: %w", table, err)
	}
	defer rows.Close()
	var pkName, pkType string
	pks := 0
	for rows.Next() {
		var (
			cid       int
			name, typ string
			notNull   int
			dflt      any
			pk        int
		)
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return "", fmt.Errorf("inspect %s: %w", table, err)
		}
		if pk > 0 {
			pks++
			pkName, pkType = name, typ
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if pks == 1 && strings.EqualFold(pkType, "INTEGER") {
		return pkName, nil
	}
	return "", nil
}

// hasNaturalIdentity reports whether the table has a unique index of its own,
// apart from the primary key.
func hasNaturalIdentity(ctx context.Context, conn *sql.Conn, table string) bool {
	idx, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA main.index_list("%s")`, table))
	if err != nil {
		return false
	}
	defer idx.Close()
	for idx.Next() {
		var (
			seq          int
			name, origin string
			unique       int
			partial      int
		)
		if err := idx.Scan(&seq, &name, &unique, &origin, &partial); err != nil {
			return false
		}
		if unique == 1 && partial == 0 && origin != "pk" {
			return true
		}
	}
	return false
}

// mergeDuplicityAlerts adds the backup's alerts to this database's, and lets a
// backup resolve an alert but never reopen one.
//
// An alert is identified by what it says, when, and what kind it is (aid,
// sequence number, both digests, time seen, kind), and an alert about a watcher
// also by that watcher's address, so a backup row that matches a local one is
// the same alert. Replacing the local row with the backup's would set an alert
// that was dealt with after the backup was taken back to unresolved, and clear
// its note. So a matching alert keeps everything it has locally, with one
// exception: if it is still open here and the backup has it resolved, the
// backup's resolution and note are taken. Alerts only the backup has are added.
//
// For a duplicity alert, source_url is deliberately not part of the identity.
// Two sources reporting one conflict are one conflict to resolve; keying on the
// source would turn it into several rows that are resolved separately and
// reopened independently. An alert about a watcher is about that watcher, so
// there the address is what tells two of them apart.
//
// One fork has one open alert (ForkKeySQL), so a backup's open alert about a
// fork that is open here too is not added. Nor is one about a fork the owner
// has since resolved here, where they had seen the alert after the backup's was
// raised: before one fork had one alert, the backup could hold a second one
// from the fork's other side, or one from before alerts held proof
// (resolvedAlertCovers). Where the backup itself holds the alert resolved here
// as resolved, its open one was raised beside or after that, and is added.
//
// An alert held on both sides, with proof only in the backup, is given it. What
// the owner resolved without proof neither closes nor keeps out one with proof.
func mergeDuplicityAlerts(ctx context.Context, tx *sql.Tx, shared []string) error {
	same := `m.aid = r.aid AND m.sequence_num = r.sequence_num
	          AND m.our_digest = r.our_digest AND m.their_digest = r.their_digest
	          AND m.detected_at = r.detected_at`
	// A backup from before an alert had a kind can still be merged. When both
	// tables have the column, a watcher alert and a duplicity alert that share
	// the other five values are not the same alert, and neither are the alerts
	// about two watchers.
	matchKind, hasProof := false, false
	for _, c := range shared {
		matchKind = matchKind || c == `"kind"`
		hasProof = hasProof || c == `"evidence_json"`
	}
	if matchKind {
		same += `
	          AND COALESCE(m.kind, 'duplicity') = COALESCE(r.kind, 'duplicity')
	          AND (COALESCE(m.kind, 'duplicity') <> 'watcher' OR COALESCE(m.source_url, '') = COALESCE(r.source_url, ''))`
	}
	closes := `COALESCE(r.resolved, 0) <> 0`
	if hasProof {
		closes += ` AND NOT (COALESCE(m.kind, 'duplicity') = 'duplicity'
		                AND COALESCE(m.evidence_json, '') <> '' AND COALESCE(r.evidence_json, '') = '')`
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE main.duplicity_alerts AS m
		   SET resolved = 1,
		       resolution_note = (SELECT r.resolution_note FROM restored.duplicity_alerts r WHERE `+same+`)
		 WHERE COALESCE(m.resolved, 0) = 0
		   AND EXISTS (SELECT 1 FROM restored.duplicity_alerts r
		                WHERE `+same+` AND `+closes+`)`); err != nil {
		return fmt.Errorf("restore the duplicity_alerts table: %w", err)
	}
	// After the resolutions, so that an alert the backup closes does not stand in
	// for the one it holds open.
	if hasProof {
		if err := takeTheBackupsProof(ctx, tx, same); err != nil {
			return fmt.Errorf("restore the duplicity_alerts table: %w", err)
		}
	}
	var kept []string
	for _, c := range shared {
		if c != `"id"` {
			kept = append(kept, c)
		}
	}
	cols := strings.Join(kept, ", ")
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(
		`INSERT OR IGNORE INTO main.duplicity_alerts (%s) SELECT %s FROM restored.duplicity_alerts AS o
		  WHERE NOT (COALESCE(o.kind, 'duplicity') = 'duplicity' AND COALESCE(o.resolved, 0) = 0
		    AND EXISTS (SELECT 1 FROM main.duplicity_alerts m JOIN main.watcher_alert_ack k ON k.alert_id = m.id
		                 WHERE m.aid = o.aid AND COALESCE(m.kind, 'duplicity') = 'duplicity' AND COALESCE(m.resolved, 0) <> 0
		                   AND `+resolvedAlertCovers("m.", "o.")+`
		                   AND k.acknowledged_at >= o.detected_at
		                   AND NOT EXISTS (SELECT 1 FROM restored.duplicity_alerts r
		                                    WHERE `+same+` AND COALESCE(r.resolved, 0) <> 0)))`,
		cols, cols)); err != nil {
		return fmt.Errorf("restore the duplicity_alerts table: %w", err)
	}
	if err := carryAlertAcknowledgements(ctx, tx, matchKind); err != nil {
		return err
	}
	return dropUnprovenBesideProven(ctx, tx)
}

// resolvedAlertCovers is whether the resolved alert m is about the fork the open
// alert o is about, and was resolved on as much proof as o has. An o without
// proof names no events, so it is also matched to an m that does, by the two
// digests both were raised on at one place, which is taken to be one fork as the
// rest of the restore takes it. An o raised on a single digest is not: it does
// not say what the other log was.
func resolvedAlertCovers(m, o string) string {
	return `(` + ForkKeySQL(m) + ` = ` + ForkKeySQL(o) + `
		      AND (COALESCE(` + m + `evidence_json, '') <> '' OR COALESCE(` + o + `evidence_json, '') = '')
		   OR COALESCE(` + o + `evidence_json, '') = '' AND ` + o + `our_digest <> '' AND ` + o + `their_digest <> ''
		      AND ` + sameDigestsSQL(m, o) + `)`
}

// sameDigestsSQL is whether two alerts were raised at one place on the same two
// digests, whichever of them each calls its own.
func sameDigestsSQL(a, b string) string {
	return strings.NewReplacer("@a.", a, "@b.", b).Replace(`(@a.sequence_num = @b.sequence_num
		      AND MIN(@a.our_digest, @a.their_digest) = MIN(@b.our_digest, @b.their_digest)
		      AND MAX(@a.our_digest, @a.their_digest) = MAX(@b.our_digest, @b.their_digest))`)
}

// takeTheBackupsProof gives an alert held on both sides, with proof only in the
// backup, that proof. One the owner resolved here without it is opened again
// where the backup's is open, and is one the owner has not seen: they had not
// seen the proof. same matches the alert here (m) to the backup's (r).
//
// A row is passed over (OR IGNORE) where another open alert here has proof of
// that same fork already.
func takeTheBackupsProof(ctx context.Context, tx *sql.Tx, same string) error {
	const without = `COALESCE(m.kind, 'duplicity') = 'duplicity' AND COALESCE(m.evidence_json, '') = ''`
	from := ` FROM restored.duplicity_alerts r WHERE ` + same + ` AND COALESCE(r.evidence_json, '') <> ''`
	rows, err := tx.QueryContext(ctx, `
		UPDATE OR IGNORE main.duplicity_alerts AS m
		   SET resolved = 0, resolution_note = '', evidence_json = (SELECT r.evidence_json`+from+`)
		 WHERE `+without+` AND COALESCE(m.resolved, 0) <> 0
		   AND EXISTS (SELECT 1`+from+` AND COALESCE(r.resolved, 0) = 0)
		RETURNING id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var opened []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		opened = append(opened, id)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range opened {
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.watcher_alert_ack WHERE alert_id = ?`, id); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `
		UPDATE OR IGNORE main.duplicity_alerts AS m SET evidence_json = (SELECT r.evidence_json`+from+`)
		 WHERE `+without+` AND EXISTS (SELECT 1`+from+`)`)
	return err
}

// dropUnprovenBesideProven leaves one open alert where one side of a restore
// held a fork with proof and the other without, both raised on the same two
// digests at the same place: the one with proof, with the earlier time the
// owner acknowledged either, by the rule of carryAlertAcknowledgements.
// ForkKeySQL cannot match the two, since only one names its events. Migration 74
// does the same for a store that is upgraded.
func dropUnprovenBesideProven(ctx context.Context, tx *sql.Tx) error {
	pairs := `
		FROM main.duplicity_alerts bare JOIN main.duplicity_alerts proven
		  ON proven.aid = bare.aid AND ` + sameDigestsSQL("proven.", "bare.") + `
		WHERE bare.kind = 'duplicity' AND COALESCE(bare.resolved, 0) = 0 AND bare.evidence_json = ''
		  AND bare.their_digest <> ''
		  AND proven.kind = 'duplicity' AND COALESCE(proven.resolved, 0) = 0 AND proven.evidence_json <> ''`
	for _, stmt := range []string{
		`INSERT INTO main.watcher_alert_ack (alert_id, acknowledged_at)
		 SELECT proven.id, MIN(k.acknowledged_at)` + strings.Replace(pairs, "WHERE", "JOIN main.watcher_alert_ack k ON k.alert_id = bare.id WHERE", 1) + `
		   AND NOT ` + forkResolvedHere("bare.", "proven.") + `
		 GROUP BY proven.id
		 ON CONFLICT(alert_id) DO UPDATE SET acknowledged_at = MIN(acknowledged_at, excluded.acknowledged_at)`,
		`DELETE FROM main.duplicity_alerts WHERE id IN (SELECT bare.id` + pairs + `)`,
		`DELETE FROM main.watcher_alert_ack WHERE alert_id NOT IN (SELECT id FROM main.duplicity_alerts)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("restore the duplicity_alerts table: %w", err)
		}
	}
	return nil
}

// forkResolvedHere is whether an alert here about the fork that alerts a and b
// are both about is resolved. It is found by the key of either, or by the
// digests either was raised on, since one without proof names no events.
func forkResolvedHere(a, b string) string {
	about := func(p string) string {
		return ForkKeySQL("d.") + ` = ` + ForkKeySQL(p) + ` OR ` + sameDigestsSQL("d.", p)
	}
	return `EXISTS (SELECT 1 FROM main.duplicity_alerts d
		WHERE d.aid = ` + a + `aid AND COALESCE(d.kind, 'duplicity') = 'duplicity' AND COALESCE(d.resolved, 0) <> 0
		  AND (` + about(a) + ` OR ` + about(b) + `))`
}

// sharedColumns lists the quoted columns present in both.
func sharedColumns(backed, live []string) []string {
	var out []string
	for _, c := range backed {
		for _, l := range live {
			if c == l {
				out = append(out, `"`+c+`"`)
				break
			}
		}
	}
	return out
}

// carryAlertAcknowledgements copies the backup's "owner has seen this" onto the
// matching alert here, matched on the alert's identity, never on its row number.
// An alert already acknowledged here keeps its own time. One still open here that
// the backup holds resolved was resolved there without the proof it has here, so
// that is not carried.
//
// Where a fork is open on both sides, the backup's alert was not added beside
// the one here, whenever each was raised, so what the owner had seen of it is
// carried to the one that stands. Not where an alert about that fork is
// resolved, in the backup or here: then the open one may be about the fork met
// again, which the owner may not have seen.
func carryAlertAcknowledgements(ctx context.Context, tx *sql.Tx, matchKind bool) error {
	var n int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM restored.sqlite_master WHERE type='table' AND name='watcher_alert_ack'`).Scan(&n); err != nil {
		return fmt.Errorf("restore alert acknowledgements: %w", err)
	}
	if n == 0 {
		return nil
	}
	sameKind := ""
	if matchKind {
		sameKind = `
		   AND COALESCE(m.kind, 'duplicity') = COALESCE(r.kind, 'duplicity')
		   AND (COALESCE(m.kind, 'duplicity') <> 'watcher' OR COALESCE(m.source_url, '') = COALESCE(r.source_url, ''))`
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT OR IGNORE INTO main.watcher_alert_ack (alert_id, acknowledged_at)
		SELECT m.id, k.acknowledged_at
		  FROM restored.watcher_alert_ack k
		  JOIN restored.duplicity_alerts r ON r.id = k.alert_id
		  JOIN main.duplicity_alerts m ON m.aid = r.aid
		 WHERE (m.sequence_num = r.sequence_num
		        AND m.our_digest = r.our_digest AND m.their_digest = r.their_digest
		        AND m.detected_at = r.detected_at`+sameKind+`
		        AND (COALESCE(m.resolved, 0) <> 0 OR COALESCE(r.resolved, 0) = 0))
		    OR (COALESCE(m.kind, 'duplicity') = 'duplicity' AND COALESCE(r.kind, 'duplicity') = 'duplicity'
		        AND COALESCE(m.resolved, 0) = 0 AND COALESCE(r.resolved, 0) = 0
		        AND `+ForkKeySQL("m.")+` = `+ForkKeySQL("r.")+`
		        AND NOT `+forkResolvedHere("m.", "r.")+`)
		 ORDER BY k.acknowledged_at`); err != nil {
		return fmt.Errorf("restore alert acknowledgements: %w", err)
	}
	return nil
}

// mergeContactKELs restores the backup's contact logs through the rule
// SaveContactKEL applies (refuseAnEarlierLog), and returns how many it kept
// the held log over.
//
// INSERT OR REPLACE let a backup put back a fork signed by a retired key, or an
// ordinary old backup wind a contact back to a key it had rotated away from. A
// held log is kept when the backup's does not carry on from it; the backup's is
// taken when it does, or when nothing is held.
func mergeContactKELs(ctx context.Context, tx *sql.Tx) (int, error) {
	type row struct {
		rec              ContactKELRecord
		kelJSON, errJSON string
	}
	var incoming []row
	rows, err := tx.QueryContext(ctx,
		`SELECT aid, kel_json, kel_verified, current_public_key, events_validated, validation_errors, validated_at
		   FROM restored.contact_kels`)
	if err != nil {
		return 0, fmt.Errorf("read the contact logs from the backup: %w", err)
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.rec.AID, &r.kelJSON, &r.rec.KelVerified, &r.rec.CurrentPublicKey,
			&r.rec.EventsValidated, &r.errJSON, &r.rec.ValidatedAt); err != nil {
			rows.Close()
			return 0, fmt.Errorf("read the contact logs from the backup: %w", err)
		}
		incoming = append(incoming, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read the contact logs from the backup: %w", err)
	}

	kept := 0
	for _, r := range incoming {
		offered := r.rec
		// A log that will not read carries on from nothing.
		if json.Unmarshal([]byte(r.kelJSON), &offered.KEL) != nil {
			offered.KEL, offered.KelVerified = nil, false
		}
		if r.errJSON != "" && r.errJSON != "null" {
			_ = json.Unmarshal([]byte(r.errJSON), &offered.ValidationErrors)
		}
		offered.sealFromVerifiedBytes()
		offered.reverify()
		// The key is whatever the backup's own events establish. A row whose
		// stated key disagrees is not taken, and is counted with the logs kept.
		if offered.settleCurrentKey() != nil {
			kept++
			continue
		}

		var heldJSON string
		var held ContactKELRecord
		switch qerr := tx.QueryRowContext(ctx,
			`SELECT kel_json, kel_verified FROM main.contact_kels WHERE aid = ?`, offered.AID).
			Scan(&heldJSON, &held.KelVerified); {
		case qerr == nil:
			if err := json.Unmarshal([]byte(heldJSON), &held.KEL); err != nil && held.KelVerified {
				return 0, fmt.Errorf("the verified log held for %s cannot be read, so the backup's cannot replace it: %w",
					offered.AID, err)
			}
			held.AID = offered.AID
			held.sealFromVerifiedBytes()
			if refuseAnEarlierLog(&held, offered) != nil {
				kept++
				continue
			}
		case qerr != sql.ErrNoRows:
			return 0, fmt.Errorf("read the held contact log for %s: %w", offered.AID, qerr)
		}
		if offered.KEL == nil {
			// Unreadable in the backup and nothing held: copy the stored text
			// as it came rather than inventing a log.
			offered.KEL = []map[string]interface{}{}
		}
		kelJSON, err := json.Marshal(offered.KEL)
		if err != nil {
			return 0, fmt.Errorf("restore the contact log for %s: %w", offered.AID, err)
		}
		errJSON, err := json.Marshal(offered.ValidationErrors)
		if err != nil {
			return 0, fmt.Errorf("restore the contact log for %s: %w", offered.AID, err)
		}
		if err := writeContactKEL(tx, offered, string(kelJSON), string(errJSON)); err != nil {
			return 0, fmt.Errorf("restore the contact log for %s: %w", offered.AID, err)
		}
	}
	return kept, nil
}

// mergeOwnerLogs restores what the backup holds about owner identities: the
// logs themselves, the places reserved in them, and what is kept beside each
// identity.
//
// Every one of these exists to keep an owner identity's log from ever holding
// two events at one place (ADR-087 decision 10), so none is merged by
// replacing rows. And none of them refuses the restore: a disagreement about
// one owner identity never keeps contacts, credentials or anything else from
// being restored, now or the next time it is tried. Per owner identity:
//
//   - A log is taken whole. Of two logs that each verify, where one carries
//     on from the other, the longer stands. Where they part, each holds a
//     validly signed event at one place, which is duplicity: the owner
//     identity is marked there, so that it anchors nothing again, and this
//     device's log stands. The backup's events from that place on, and the
//     Identity Agent they anchor, are not kept as evidence: only the place
//     is recorded. A log that does not verify up to the place where
//     they part proves nothing there and marks nothing. Of two logs, the one
//     that verifies stands, this device's where both or neither do, and a log
//     only the backup holds is taken only if it verifies.
//   - A reservation of the backup is taken only if its bytes are the
//     interaction it describes, anchoring the Identity Agent the backup
//     records, and it records one (restoredReservationHolds). The places reserved follow the log
//     that stands. A place it holds an
//     event at keeps the reservation of that event, done, and no other. The
//     place after its tip keeps one waiting reservation, and only one that
//     follows the tip: one whose event was kept elsewhere over one never
//     kept, then this device's. A reservation never kept was never signed
//     and sent, so dropping it publishes nothing. Nothing beyond that place
//     is kept.
//   - What is kept beside an identity only ever gains: a kind, having been
//     given up, a known duplicity. Its key index is this device's where it
//     holds one. The Identity Agent it anchors is the one recorded by the
//     side whose log and reservations stand.
func mergeOwnerLogs(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT aid FROM restored.machine_owner_identities
		UNION SELECT aid FROM main.machine_owner_identities ORDER BY aid`)
	if err != nil {
		return fmt.Errorf("list the owner identities: %w", err)
	}
	var owners []string
	for rows.Next() {
		var aid string
		if err := rows.Scan(&aid); err != nil {
			rows.Close()
			return fmt.Errorf("list the owner identities: %w", err)
		}
		owners = append(owners, aid)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return fmt.Errorf("list the owner identities: %w", err)
	}
	// The identity this database holds is never one of the owner identities
	// a machine keeps, whatever a backup lists: its key log is extended only
	// through saveEvent, which holds each event to the rule the device set.
	var held string
	if err := tx.QueryRowContext(ctx, `SELECT aid FROM main.identity ORDER BY rowid LIMIT 1`).Scan(&held); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("read the identity held: %w", err)
	}
	for _, aid := range owners {
		if aid == held {
			continue
		}
		if err := mergeOwnerIdentity(ctx, tx, aid); err != nil {
			return err
		}
	}
	return nil
}

// ownerSide is what one database holds about one owner identity.
type ownerSide struct {
	schema   string
	id       MachineOwnerIdentity
	found    bool
	events   []EventRecord
	reserved map[int]OwnerLogReservation
}

func readOwnerSide(ctx context.Context, tx *sql.Tx, schema, aid string) (ownerSide, error) {
	side := ownerSide{schema: schema, reserved: map[int]OwnerLogReservation{}}
	id, err := scanMachineOwner(tx.QueryRowContext(ctx, fmt.Sprintf(
		`SELECT %s FROM %s.machine_owner_identities WHERE aid = ?`, machineOwnerColumns, schema), aid))
	switch {
	case err == nil:
		side.id, side.found = id, true
	case err != sql.ErrNoRows:
		return side, fmt.Errorf("read owner identity %s: %w", aid, err)
	}
	if side.events, err = logIn(ctx, tx, schema, aid); err != nil {
		return side, err
	}
	res, err := tx.QueryContext(ctx, fmt.Sprintf(
		`SELECT owner_aid, seq_num, prior_digest, digest, event_bytes_b64, state
		   FROM %s.owner_log_reservations WHERE owner_aid = ?`, schema), aid)
	if err != nil {
		return side, fmt.Errorf("read the reserved places of owner identity %s: %w", aid, err)
	}
	defer res.Close()
	for res.Next() {
		var r OwnerLogReservation
		if err := res.Scan(&r.OwnerAID, &r.SN, &r.PriorDigest, &r.Digest, &r.RawB64, &r.State); err != nil {
			return side, fmt.Errorf("read the reserved places of owner identity %s: %w", aid, err)
		}
		side.reserved[r.SN] = r
	}
	return side, res.Err()
}

// mergeOwnerIdentity merges what the backup holds about one owner identity
// into what this device holds, by the rules mergeOwnerLogs states.
func mergeOwnerIdentity(ctx context.Context, tx *sql.Tx, aid string) error {
	held, err := readOwnerSide(ctx, tx, "main", aid)
	if err != nil {
		return err
	}
	offered, err := readOwnerSide(ctx, tx, "restored", aid)
	if err != nil {
		return err
	}

	// Where its key comes from. One identifier is one founding from one key,
	// so the two sides can only differ if one of them is damaged: the restore
	// is refused rather than either kept.
	if held.found && offered.found && (held.id.KeyScheme != offered.id.KeyScheme ||
		!bytes.Equal(held.id.KeyBytes, offered.id.KeyBytes)) {
		return fmt.Errorf("owner identity %s is kept here with another key than the backup's, "+
			"so the backup is not restored", aid)
	}

	// The log. Where the two part, only the place is recorded (forkedAt):
	// the backup's events from there on, and what they anchor, are not kept
	// as evidence of the duplicity.
	from, forkedAt := ownerLogToTake(aid, held.events, offered.events)
	kept := held.events
	if from >= 0 {
		kept = append(append([]EventRecord{}, held.events[:from]...), offered.events[from:]...)
		if err := takeLogFrom(ctx, tx, aid, from, offered.events[from:]); err != nil {
			return err
		}
	}

	// The places reserved.
	places := map[int]bool{}
	for sn := range held.reserved {
		places[sn] = true
	}
	for sn := range offered.reserved {
		places[sn] = true
	}
	heldKept, offeredKept := false, false
	for sn := range places {
		h, inHeld := held.reserved[sn]
		o, inOffered := offered.reserved[sn]
		// A row of the backup is taken only if it is what it says it is,
		// anchoring what the backup records its owner identity anchoring:
		// nothing here wrote it.
		if inOffered && !restoredReservationHolds(o, offered.id.AnchoredM) {
			inOffered = false
		}
		keep, state := reservationToKeep(kept, sn, h, inHeld, o, inOffered)
		switch keep {
		case "main":
			heldKept = true
			offeredKept = offeredKept || (inOffered && o.RawB64 == h.RawB64)
			if _, err := tx.ExecContext(ctx, `UPDATE main.owner_log_reservations SET state = ?
				WHERE owner_aid = ? AND seq_num = ?`, state, aid, sn); err != nil {
				return fmt.Errorf("restore the reserved places of owner identity %s: %w", aid, err)
			}
			continue
		case "restored":
			offeredKept = true
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM main.owner_log_reservations
			WHERE owner_aid = ? AND seq_num = ?`, aid, sn); err != nil {
			return fmt.Errorf("restore the reserved places of owner identity %s: %w", aid, err)
		}
		if keep == "restored" {
			if _, err := tx.ExecContext(ctx, `INSERT INTO main.owner_log_reservations
				       (owner_aid, seq_num, prior_digest, digest, event_bytes_b64, state, reserved_at)
				SELECT owner_aid, seq_num, prior_digest, digest, event_bytes_b64, ?, reserved_at
				  FROM restored.owner_log_reservations WHERE owner_aid = ? AND seq_num = ?`,
				state, aid, sn); err != nil {
				return fmt.Errorf("restore the reserved places of owner identity %s: %w", aid, err)
			}
		}
	}

	// What is kept beside it.
	merged := held.id
	if !held.found {
		merged = offered.id
	}
	if merged.Kind == "" {
		merged.Kind = offered.id.Kind
	}
	if merged.GivenUpFor == "" {
		merged.GivenUpFor = offered.id.GivenUpFor
	}
	for _, at := range []*int{held.id.DuplicitousAt, offered.id.DuplicitousAt, &forkedAt} {
		if at != nil && *at >= 0 && (merged.DuplicitousAt == nil || *at < *merged.DuplicitousAt) {
			v := *at
			merged.DuplicitousAt = &v
		}
	}
	// The side whose log stands first, and only a side whose reservations
	// stand, unless neither has any.
	first, second := held, offered
	firstKept, secondKept := heldKept, offeredKept
	if from >= 0 {
		first, second, firstKept, secondKept = offered, held, offeredKept, heldKept
	}
	merged.AnchoredM = ""
	for _, c := range []struct {
		side ownerSide
		ok   bool
	}{{first, firstKept}, {second, secondKept}, {first, !heldKept && !offeredKept}, {second, !heldKept && !offeredKept}} {
		if c.ok && c.side.id.AnchoredM != "" {
			merged.AnchoredM = c.side.id.AnchoredM
			break
		}
	}
	var dup any
	if merged.DuplicitousAt != nil {
		dup = *merged.DuplicitousAt
	}
	if held.found {
		_, err = tx.ExecContext(ctx, `UPDATE main.machine_owner_identities
			SET kind = ?, anchored_m = ?, given_up_for = ?, duplicitous_at = ? WHERE aid = ?`,
			merged.Kind, merged.AnchoredM, merged.GivenUpFor, dup, aid)
	} else {
		_, err = tx.ExecContext(ctx, `INSERT INTO main.machine_owner_identities
			       (aid, key_index, minted_at, kind, anchored_m, given_up_for, duplicitous_at, key_scheme, key_bytes)
			SELECT aid, key_index, minted_at, ?, ?, ?, ?, key_scheme, key_bytes FROM restored.machine_owner_identities WHERE aid = ?`,
			merged.Kind, merged.AnchoredM, merged.GivenUpFor, dup, aid)
	}
	if isUniqueViolation(err) {
		return fmt.Errorf("owner identity %s in the backup is made from the bytes of another kept here: %w", aid, ErrDrawRepeated)
	}
	if err != nil {
		return fmt.Errorf("restore owner identity %s: %w", aid, err)
	}
	return nil
}

// restoredReservationHolds says whether a reservation read from a backup
// describes its own bytes (OwnerLogReservation.Anchors) and anchors the
// Identity Agent the backup records its owner identity anchoring. A place is
// reserved only together with recording that Identity Agent
// (ReserveOwnerLogPlace), so a backup holding a reservation and recording
// none is not one this code wrote, and its reservation is not taken.
func restoredReservationHolds(r OwnerLogReservation, anchoredM string) bool {
	sealed, err := r.Anchors()
	return err == nil && anchoredM != "" && sealed == anchoredM
}

// reservationToKeep decides which reservation stands at place sn of an owner
// identity's log, once kept is the log that stands: "main" for this device's,
// "restored" for the backup's, or "" for none, and the state it stands in.
func reservationToKeep(kept []EventRecord, sn int, h OwnerLogReservation, inHeld bool,
	o OwnerLogReservation, inOffered bool) (string, string) {
	switch {
	case sn < len(kept):
		// The log holds an event here: only its own reservation stands.
		if inHeld && h.RawB64 == kept[sn].RawBytesB64 {
			return "main", OwnerLogDone
		}
		if inOffered && o.RawB64 == kept[sn].RawBytesB64 {
			return "restored", OwnerLogDone
		}
		return "", ""
	case sn == len(kept) && sn > 0:
		// The place after the tip: one reservation that follows the tip. One
		// whose event was kept somewhere was signed, and may have been sent,
		// so it stands over one that never was, to be finished with the same
		// bytes rather than any others.
		tip, _ := drivers.EventIDOfRawB64(kept[sn-1].RawBytesB64)
		follows := func(r OwnerLogReservation) bool { return tip != "" && r.PriorDigest == tip }
		heldFits, offeredFits := inHeld && follows(h), inOffered && follows(o)
		switch {
		case offeredFits && o.State == OwnerLogDone && !(heldFits && h.State == OwnerLogDone):
			return "restored", OwnerLogReserved
		case heldFits:
			return "main", OwnerLogReserved
		case offeredFits:
			return "restored", OwnerLogReserved
		}
	}
	return "", ""
}

// ownerLogToTake decides which copy of an owner identity's key log stands.
// from is the sequence number from which the backup's events replace every
// held event, or -1 to keep the held log as it is. forkedAt is the first place
// at which the two logs hold different events, each verified up to and
// including its own, or -1.
func ownerLogToTake(aid string, held, offered []EventRecord) (from, forkedAt int) {
	forkedAt = -1
	if len(offered) == 0 {
		return -1, -1
	}
	offeredVerifies := isVerifiedLogOf(aid, offered)
	if len(held) == 0 {
		if offeredVerifies {
			return 0, -1
		}
		return -1, -1
	}
	heldVerifies := isVerifiedLogOf(aid, held)
	parted := -1
	for i := 0; i < len(held) && i < len(offered); i++ {
		if held[i].RawBytesB64 != offered[i].RawBytesB64 {
			parted = i
			break
		}
	}
	if parted >= 0 && isVerifiedLogOf(aid, held[:parted+1]) && isVerifiedLogOf(aid, offered[:parted+1]) {
		forkedAt = parted
	}
	switch {
	case !offeredVerifies:
		return -1, forkedAt
	case !heldVerifies:
		return 0, forkedAt
	case parted < 0 && len(offered) > len(held):
		return len(held), forkedAt
	}
	return -1, forkedAt
}

// isVerifiedLogOf says whether stored events are aid's key log, complete from
// its founding and signed throughout, as every log is judged.
func isVerifiedLogOf(aid string, events []EventRecord) bool {
	for i, ev := range events {
		if ev.SequenceNumber != i {
			return false
		}
	}
	signed, err := SignedLogOf(events)
	if err != nil {
		return false
	}
	messages, err := drivers.StoredLogMessages(signed)
	if err != nil {
		return false
	}
	_, err = drivers.VerifiedLogOf(aid, messages)
	return err == nil
}

// mergeContacts brings the backup's contacts in without ever taking a key
// away from a contact or giving one key to two.
//
//   - A contact the backup holds and this device does not is added, with its
//     own identifier and the bytes its key is made from.
//   - A contact both hold, where this device's row already has its own
//     identifier, is left as it is here: that identifier is the one the other
//     party knows, and it is at least as new as the backup's. Otherwise the
//     backup's row is taken, as every other table's is.
//   - A contact of the backup whose bytes are the bytes of another contact
//     here refuses the whole restore. One draw is one contact, so it can only
//     mean two devices drew the same bytes or one of the two is damaged, and
//     taking it would delete one of them (a unique index meeting INSERT OR
//     REPLACE deletes the other row).
func mergeContacts(ctx context.Context, tx *sql.Tx, cols string) error {
	var clash string
	switch err := tx.QueryRowContext(ctx, `SELECT r.aid FROM restored.contacts r
		JOIN main.contacts m ON m.key_bytes = r.key_bytes AND m.aid <> r.aid
		WHERE r.key_bytes IS NOT NULL LIMIT 1`).Scan(&clash); {
	case err == nil:
		return fmt.Errorf("the backup's contact %s is made from the bytes of another contact here, "+
			"so the backup is not restored: %w", clash, ErrDrawRepeated)
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("compare the backup's contacts with these: %w", err)
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(
		`INSERT OR REPLACE INTO main.contacts (%s) SELECT %s FROM restored.contacts r
		  WHERE NOT EXISTS (SELECT 1 FROM main.contacts m WHERE m.aid = r.aid
		                     AND (m.relationship_aid <> '' OR m.key_bytes IS NOT NULL))`,
		cols, cols)); err != nil {
		return fmt.Errorf("restore the contacts table: %w", err)
	}
	return nil
}
