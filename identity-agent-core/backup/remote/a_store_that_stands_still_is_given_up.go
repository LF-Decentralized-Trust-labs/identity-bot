package remote

import (
	"net"
	"time"
)

// A STORE THAT STANDS STILL IS GIVEN UP.
//
// A store reached over a connection of its own (SFTP, SMB) has no limit on
// the whole of an archive: one is as large as its data, and a line is as
// slow as it is. What it may not do is stand still. A connection on which
// nothing has been read or written for aStoreStandsStillFor is closed to
// whatever is waiting on it, which fails that store's turn with an error
// recorded against that destination, and lets the run go on to the others.
// Without it a store that accepts a connection and never answers would hold
// the run, and every run after it, for as long as it stayed silent.

// aStoreStandsStillFor is how long nothing may move on a store's connection
// before it is given up: as long as a paired machine is given.
var aStoreStandsStillFor = 2 * time.Minute

// dialAStore connects to a store and answers a connection that is given up
// when it stands still.
func dialAStore(address string) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", address, 30*time.Second)
	if err != nil {
		return nil, err
	}
	moves := &movesOrIsGivenUp{Conn: conn, still: aStoreStandsStillFor}
	moves.moved()
	return moves, nil
}

// movesOrIsGivenUp puts the connection's deadline, for reading and writing
// both, aStoreStandsStillFor after the last byte that moved either way. A
// read that waits while the writing goes on is waited for; one that waits
// while nothing moves at all ends with the deadline.
type movesOrIsGivenUp struct {
	net.Conn
	still time.Duration
}

func (m *movesOrIsGivenUp) moved() { _ = m.Conn.SetDeadline(time.Now().Add(m.still)) }

func (m *movesOrIsGivenUp) Read(p []byte) (int, error) {
	n, err := m.Conn.Read(p)
	if n > 0 {
		m.moved()
	}
	return n, err
}

func (m *movesOrIsGivenUp) Write(p []byte) (int, error) {
	n, err := m.Conn.Write(p)
	if n > 0 {
		m.moved()
	}
	return n, err
}
