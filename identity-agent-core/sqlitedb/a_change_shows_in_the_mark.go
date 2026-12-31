package sqlitedb

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
)

// Changes tells whether a database has changed since it was last asked, for
// much less than reading what the database holds. It is for whoever has read
// something dear and wants to know whether to read it again.
//
// It asks SQLite itself (PRAGMA data_version), on a connection of its own that
// never writes. That number moves with every commit by any other connection,
// of this process or another, and only once what was committed can be read. A
// checkpoint may move it too, which costs whoever asks one more reading. A
// notice sent from inside a commit (OpenAndTellOfEachWrite) comes before that,
// so whoever read on it could keep what stood before the commit as if it were
// what stands after it.
type Changes struct {
	path   string
	mu     sync.Mutex
	db     *sql.DB
	conn   *sql.Conn
	opened uint64 // which opening conn is, since two of them count apart
	closed bool
}

var changesOpened atomic.Uint64

// ChangesOf is the Changes of the database at path. It opens nothing until it
// is first asked.
func ChangesOf(path string) *Changes { return &Changes{path: path} }

var errChangesClosed = errors.New("the database is closed")

// Mark stands for what the database holds now. Take it BEFORE reading: while a
// later Mark is the same, nothing was committed since, and what was read still
// stands. A change that comes between the mark and the reading only makes the
// next Mark differ, so it is read once more than needed and never missed.
//
// The size and time of the database's files are part of it, so that most
// changes made to them past SQLite show too. One that leaves both as they were
// does not: who can do that must be kept from the files, and what is read should
// be read afresh now and then.
//
// An error means nothing is known: read again. Marks of different openings are
// never the same.
func (c *Changes) Mark() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", errChangesClosed
	}
	ctx := context.Background()
	if c.conn == nil {
		if err := c.open(ctx); err != nil {
			return "", err
		}
	}
	files := ""
	for _, name := range []string{c.path, c.path + "-wal"} {
		fi, err := os.Stat(name)
		switch {
		case err == nil:
			files += fmt.Sprintf(" %d %d", fi.Size(), fi.ModTime().UnixNano())
		case errors.Is(err, fs.ErrNotExist) && name != c.path:
			files += " none"
		default:
			return "", fmt.Errorf("the database's file: %w", err)
		}
	}
	var version int64
	if err := c.conn.QueryRowContext(ctx, "PRAGMA data_version").Scan(&version); err != nil {
		c.letGo()
		return "", fmt.Errorf("whether the database changed: %w", err)
	}
	return fmt.Sprintf("%d %d%s", c.opened, version, files), nil
}

func (c *Changes) open(ctx context.Context) error {
	db, err := sql.Open("sqlite", URI(c.path, fmt.Sprintf("mode=rw&_pragma=busy_timeout(%d)&_pragma=query_only(1)", BusyTimeoutMS)))
	if err != nil {
		return err
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return fmt.Errorf("whether the database changed: %w", err)
	}
	c.db, c.conn, c.opened = db, conn, changesOpened.Add(1)
	return nil
}

func (c *Changes) letGo() error {
	if c.conn == nil {
		return nil
	}
	err := errors.Join(c.conn.Close(), c.db.Close())
	c.conn, c.db = nil, nil
	return err
}

// Close lets the database's file go. Mark answers with an error from then on.
func (c *Changes) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return c.letGo()
}
