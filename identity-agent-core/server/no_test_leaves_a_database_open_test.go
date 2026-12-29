package server

import (
	"bytes"
	"fmt"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"identity-agent-core/store"
)

// databasesLeftOpenAtMost is how many databases may still be open once every
// test has ended. On Linux none is, but for databasesNobodyCanClose. The rest is
// room for a test that runs only on another system: too little for a fixture
// many tests share to leave its database open unseen.
const databasesLeftOpenAtMost = 10

// databasesNobodyCanClose is how many databases tests left open because New
// answered an error after opening them: no server is handed back to close.
var databasesNobodyCanClose atomic.Int64

// tooManyLeftOpen says what to do where the tests that ran left more databases
// open than they may, and is "" where they did not. Each one left open keeps
// about 1 MB until the whole run has ended, so a few in every test are more
// than a gigabyte in the end.
func tooManyLeftOpen() string {
	most := databasesLeftOpenAtMost + int(databasesNobodyCanClose.Load())
	left := openDatabasesOnceAtMost(most)
	if left <= most {
		return ""
	}
	return fmt.Sprintf("the tests left %d databases open, and may leave %d: a test closes what it opens. "+
		"Hand a server you put together to endsItsBackgroundWork, end one that New made with stopsForReal, "+
		"and close a store or an activity log you open yourself in t.Cleanup. "+
		"To find the test, run fewer of them with -run; one test alone is seen with -count=%d", left, most, databasesLeftOpenAtMost+1)
}

// openDatabasesOnceAtMost is openDatabases, once no more than most are open or
// after two seconds: what closes a database has returned a moment before its
// goroutine is gone.
func openDatabasesOnceAtMost(most int) int {
	for until := time.Now().Add(2 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if n := openDatabases(); n <= most || time.Now().After(until) {
			return n
		}
	}
}

// openDatabases is how many databases the stores and activity logs of this
// process hold open: each has one goroutine in sqlitedb.KeepSmall until it is
// closed.
func openDatabases() int {
	var all bytes.Buffer
	if err := pprof.Lookup("goroutine").WriteTo(&all, 1); err != nil {
		panic(err)
	}
	open := 0
	// Goroutines in the same place are one entry: "12 @ 0x… 0x…", then its calls.
	for _, entry := range strings.Split(all.String(), "\n\n") {
		if !strings.Contains(entry, "/sqlitedb.KeepSmall.") {
			continue
		}
		for _, line := range strings.Split(entry, "\n") {
			if n, _, ok := strings.Cut(line, " @ "); ok {
				if n, err := strconv.Atoi(n); err == nil {
					open += n
				}
			}
		}
	}
	return open
}

// The count above sees a database that is open and not one that is closed. If
// it saw none, the check at the end of the run would pass and prove nothing.
func TestAnOpenDatabaseIsCounted(t *testing.T) {
	// A database an earlier test closed may still be counted for a moment.
	before := openDatabasesOnceAtMost(0)
	var opened []*store.SQLiteStore
	for range 3 {
		ds, err := store.NewSQLiteStore(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ds.Close() })
		opened = append(opened, ds)
	}
	if n := openDatabases(); n != before+3 {
		t.Errorf("with 3 more databases open, %d are counted, and %d were before", n, before)
	}
	for _, ds := range opened {
		ds.Close()
	}
	if n := openDatabasesOnceAtMost(before); n != before {
		t.Errorf("once they are closed %d are counted, and %d were before", n, before)
	}
}
