// Package sqlitedb is the one way this agent opens a SQLite database.
//
// The driver applies a setting to every connection the pool opens only when
// it is given in the connection string as _pragma=name(value). A PRAGMA run
// once with Exec reaches whichever single connection ran it, and parameters in
// other drivers' forms (_busy_timeout, _journal_mode) are ignored outright, so
// every other connection waited for nothing on a busy database and failed at
// once, and journaled in the default mode.
package sqlitedb

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"

	"modernc.org/sqlite"
)

// BusyTimeoutMS is how long a connection waits for a busy database.
const BusyTimeoutMS = 5000

// Settings are what differs between the databases this agent keeps.
type Settings struct {
	// ForeignKeys enforces the database's foreign keys.
	ForeignKeys bool
}

// Open opens the SQLite database at path with every setting applied to every
// connection.
func Open(path string, s Settings) (*sql.DB, error) {
	db, err := sql.Open("sqlite", DSN(path, s))
	if err != nil {
		return nil, err
	}
	if err := freeInStepsIfNew(db, path); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// freeInStepsIfNew makes a database that does not exist yet free the pages of
// deleted rows in steps (auto_vacuum INCREMENTAL). The setting takes effect
// only before the first table is made, and asking for it on every connection
// would write the file's header each time one opens, even to read, so it is
// set once, here, on an empty database. One made before is converted by
// FreeInStepsWhenThereIsRoom.
func freeInStepsIfNew(db *sql.DB, path string) error {
	if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
		return nil
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "PRAGMA auto_vacuum = INCREMENTAL"); err != nil {
		return err
	}
	// VACUUM writes the setting into the empty database's header, so it holds
	// whichever connection makes the first table.
	_, err = conn.ExecContext(ctx, "VACUUM")
	return err
}

// OpenAndTellOfEachWrite is Open, and calls written each time a connection of
// the database commits something it wrote, whichever part of the program
// wrote it. written is called from inside the commit, so it must return at
// once and must not use the database: it is for setting a timer.
//
// It is how something that depends on what the database holds hears of every
// change without each write having to remember to say so.
//
// forget ends it for this opening: called when the database is closed, so
// nothing is kept of a database no longer open. It leaves a later opening of
// the same path as it is.
func OpenAndTellOfEachWrite(path string, s Settings, written func()) (db *sql.DB, forget func(), err error) {
	dsn := DSN(path, s)
	tellsOfWrites.Do(func() {
		sqlite.RegisterConnectionHook(func(conn sqlite.ExecQuerierContext, dsn string) error {
			toldOfWrites.Lock()
			told := toldOfWrites.byDSN[dsn]
			toldOfWrites.Unlock()
			hooks, ok := conn.(sqlite.HookRegisterer)
			if told == nil || !ok {
				return nil
			}
			hooks.RegisterCommitHook(func() int32 {
				if written := told.written.Load(); written != nil {
					(*written)()
				}
				return 0 // the commit goes on
			})
			return nil
		})
	})
	mine := &toldOfAWrite{}
	mine.written.Store(&written)
	toldOfWrites.Lock()
	if toldOfWrites.byDSN == nil {
		toldOfWrites.byDSN = map[string]*toldOfAWrite{}
	}
	toldOfWrites.byDSN[dsn] = mine
	toldOfWrites.Unlock()
	forget = func() {
		// A connection keeps what it was given for as long as the process
		// runs, so what it was given lets go of what was to be told.
		mine.written.Store(nil)
		toldOfWrites.Lock()
		if toldOfWrites.byDSN[dsn] == mine {
			delete(toldOfWrites.byDSN, dsn)
		}
		toldOfWrites.Unlock()
	}
	db, err = sql.Open("sqlite", dsn)
	if err != nil {
		forget()
		return nil, nil, err
	}
	if err := freeInStepsIfNew(db, path); err != nil {
		db.Close()
		forget()
		return nil, nil, err
	}
	return db, forget, nil
}

// toldOfAWrite is what one opening of a database asked to be told with.
type toldOfAWrite struct{ written atomic.Pointer[func()] }

var (
	tellsOfWrites sync.Once
	toldOfWrites  struct {
		sync.Mutex
		byDSN map[string]*toldOfAWrite
	}
)

// WALLimitBytes is the most a database's write-ahead log is left holding on
// disk once it has been checkpointed: a burst of writes grows the log, and
// without a limit the file stays at its largest for as long as the database
// is open, on a disk the Identity Agent's other stores share.
const WALLimitBytes = 4 << 20

// DSN is the connection string Open uses. A database Open makes frees the
// pages of deleted rows in steps (freeInStepsIfNew); KeepSmall takes the steps.
func DSN(path string, s Settings) string {
	pragmas := []string{"busy_timeout(5000)", "journal_mode(WAL)", "synchronous(NORMAL)",
		fmt.Sprintf("journal_size_limit(%d)", WALLimitBytes)}
	if s.ForeignKeys {
		pragmas = append(pragmas, "foreign_keys(1)")
	}
	return URI(path, "_pragma="+strings.Join(pragmas, "&_pragma="))
}

// InForce reads back, from each of n separate connections of db, the
// settings Open applies, as "busy_timeout journal_mode synchronous
// foreign_keys", so a store can show every connection has them.
func InForce(db *sql.DB, n int) ([]string, error) {
	ctx := context.Background()
	var conns []*sql.Conn
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()
	var out []string
	for i := 0; i < n; i++ {
		c, err := db.Conn(ctx)
		if err != nil {
			return nil, err
		}
		var busy, sync, fk int
		var mode string
		for q, dst := range map[string]interface{}{
			"PRAGMA busy_timeout": &busy, "PRAGMA journal_mode": &mode,
			"PRAGMA synchronous": &sync, "PRAGMA foreign_keys": &fk,
		} {
			if err := c.QueryRowContext(ctx, q).Scan(dst); err != nil {
				c.Close()
				return nil, err
			}
		}
		out = append(out, fmt.Sprintf("%d %s %d %d", busy, mode, sync, fk))
		if db.Stats().MaxOpenConnections == 1 {
			c.Close() // one at a time where only one may be open
		} else {
			conns = append(conns, c)
		}
	}
	return out, nil
}
