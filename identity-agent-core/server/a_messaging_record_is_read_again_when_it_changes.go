package server

import (
	"errors"
	"io/fs"
	"os"
	"time"

	"identity-agent-core/keysetfiles"
)

// The peers list is asked about several times for every private message, before
// anything about the sender is proven. It grows with the parties this Identity
// Agent knows, and decoding it takes most of the time those questions cost. So
// what it says is remembered until the file changes.
//
// The key the messaging keysets are sealed under is remembered beside it, since
// opening it asks the device's hardware (keysets). The private messaging keys
// themselves are never kept: whatever needs one opens its own file, uses it and
// lets it go. The peers list says who this Identity Agent talks to and the key
// opens its messages, so both are forgotten when the identity is locked and
// when the server stops (dropWhatTheWorkCached), and a locked or stopping
// server keeps nothing (mayRemember).

// messagingRecords is what one server remembers of its messaging records. The
// zero value is ready to use. Its fields are read and set under didcommMu; the
// maps in it are never changed once kept.
type messagingRecords struct {
	peers  keptUntilChanged[map[string]peerRecord]
	opened keysetfiles.Opened
}

// recordSettles is how long a file must have been left alone before what was
// read from it is remembered. A file changed twice within one tick of its
// filesystem's clock shows the same time for both, so a copy taken between the
// two would never be seen to be old. The coarsest clock in use is FAT's, two
// seconds.
const recordSettles = 3 * time.Second

// keptUntilChanged is what was read from one file, and which file that was.
type keptUntilChanged[T any] struct {
	from os.FileInfo // nil when nothing is remembered
	held T
}

// get is what the file at path says: the remembered copy while the file is the
// one it was read from, otherwise what read returns. It is remembered only if
// mayKeep, if the file was the same before and after the reading, and if it has
// been left alone for recordSettles. An error is never remembered, so a file
// that cannot be read is tried, and reported, every time.
func (k *keptUntilChanged[T]) get(path string, mayKeep bool, read func() (T, error)) (T, error) {
	before, err := statRecord(path)
	if err == nil && k.from != nil && sameRecord(k.from, before) {
		return k.held, nil
	}
	*k = keptUntilChanged[T]{}
	held, rerr := read()
	if rerr != nil || err != nil || !mayKeep || time.Since(before.ModTime()) < recordSettles {
		return held, rerr
	}
	if after, err := statRecord(path); err == nil && sameRecord(before, after) {
		k.from, k.held = before, held
	}
	return held, nil
}

func statRecord(path string) (os.FileInfo, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// On Windows the file's own number is looked up by path the first time
	// it is compared. Compared here, it is this file's, not that of whatever
	// has taken the path by then.
	if !os.SameFile(fi, fi) {
		return nil, errors.New("the file cannot be told from another")
	}
	return fi, nil
}

// sameRecord reports whether a and b are one file, unchanged. Every record here
// is replaced by a new file renamed over it, by this process, another one or a
// restore, so a change nearly always shows as another file. One written in
// place shows in its size or its time.
func sameRecord(a, b fs.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && a.Mode() == b.Mode()
}

// mayRemember reports whether what a messaging record says may be kept: not by
// a locked identity, and not by a server that is stopping, whose last requests
// are still answered after it has forgotten. Callers hold didcommMu, which the
// forgetting takes too, so nothing kept before the change outlives it.
func (s *CoreServer) mayRemember() bool {
	return s.openToDoWork() && !s.backgroundEnded()
}

// peersNow is the peers list as the file has it, remembered or read. Callers
// hold didcommMu, and never change the map (loadPeers gives one to change).
func (s *CoreServer) peersNow() (map[string]peerRecord, error) {
	return s.messaging.peers.get(s.didcommPeersPath(), s.mayRemember(), s.loadPeers)
}

// forgetMessagingRecords drops what is remembered of the messaging records.
func (s *CoreServer) forgetMessagingRecords() {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	s.messaging.opened.Forget()
	s.messaging = messagingRecords{}
}
