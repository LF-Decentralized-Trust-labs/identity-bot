package server

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"time"
)

// The two messaging records, the peers list and the messaging key file, are
// asked about several times for every private message, before anything about
// the sender is proven. One grows with the parties this Identity Agent knows,
// the other with the identities and AI agents it holds keys for, and decoding
// one takes most of the time those questions cost. So what they say is
// remembered until the file changes.
//
// Only what is no secret is remembered: the peers list, which holds the other
// parties' public keys and addresses, and the names the messaging key file
// files its keys under. The private keys are never kept: whatever needs one
// reads the file, uses it and lets it go. The peers list still says who this
// Identity Agent talks to, so it is forgotten when the identity is locked and
// when the server stops (dropWhatTheWorkCached), and a locked or stopping
// server keeps nothing (mayRemember).

// messagingRecords is what one server remembers of its messaging records. The
// zero value is ready to use. Its fields are read and set under didcommMu; the
// maps in it are never changed once kept.
type messagingRecords struct {
	peers    keptUntilChanged[map[string]peerRecord]
	keyNames keptUntilChanged[map[string]bool]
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

// peersNow is the peers list as the file has it. The map may be the remembered
// one: callers read it and never change it (loadPeers returns one to change).
// Callers hold didcommMu.
func (s *CoreServer) peersNow() (map[string]peerRecord, error) {
	return s.messaging.peers.get(s.didcommPeersPath(), s.mayRemember(), s.readPeers)
}

// loadPeers is the peers list, for a caller that changes it and saves it.
// Callers hold didcommMu.
func (s *CoreServer) loadPeers() (map[string]peerRecord, error) {
	m, err := s.peersNow()
	if err != nil {
		return nil, err
	}
	return maps.Clone(m), nil
}

// keySetNames is every name the messaging key file files a keyset under.
// Callers hold didcommMu, and never change the map.
func (s *CoreServer) keySetNames() (map[string]bool, error) {
	return s.messaging.keyNames.get(s.didcommKeysPath(), s.mayRemember(), func() (map[string]bool, error) {
		keys, err := s.loadDIDCommKeys()
		if err != nil {
			return nil, err
		}
		names := make(map[string]bool, len(keys))
		for name := range keys {
			names[name] = true
		}
		return names, nil
	})
}

// forgetMessagingRecords drops what is remembered of the messaging records.
func (s *CoreServer) forgetMessagingRecords() {
	didcommMu.Lock()
	defer didcommMu.Unlock()
	s.messaging = messagingRecords{}
}
