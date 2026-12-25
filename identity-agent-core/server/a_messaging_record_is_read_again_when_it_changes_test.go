package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"identity-agent-core/atomicfile"
	"identity-agent-core/didcomm"
	"identity-agent-core/internal/coretypes"
	"identity-agent-core/keysetfiles"
	"identity-agent-core/secureenclave/seedwraptest"
)

// lastWrittenAt sets when the file at path was last written, for one long
// enough ago to be remembered once it is read, or not.
func lastWrittenAt(t *testing.T, path string, when time.Time) {
	t.Helper()
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
}

func anHourAgo() time.Time { return time.Now().Add(-time.Hour).Truncate(time.Second) }

func knows(t *testing.T, s *CoreServer, aid string) bool {
	t.Helper()
	_, ok, err := s.peerFor(aid)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func holdsKeysFor(t *testing.T, s *CoreServer, aid string) bool {
	t.Helper()
	ok, err := s.hasKeySet(aid)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func recordsPeer(t *testing.T, s *CoreServer, aid string) {
	t.Helper()
	didcommMu.Lock()
	defer didcommMu.Unlock()
	peers, err := s.loadPeers()
	if err != nil {
		t.Fatal(err)
	}
	peers[aid] = peerRecord{AID: aid, Endpoint: "https://" + strings.ToLower(aid) + ".example/didcomm"}
	if err := s.savePeers(peers); err != nil {
		t.Fatal(err)
	}
}

// aCoreThatRemembersBothRecords knows the peer EAnn and holds keys for EOwn. It
// remembers the peers list, last written at the time returned, and the key its
// messaging keysets are sealed under.
func aCoreThatRemembersBothRecords(t *testing.T) (*CoreServer, time.Time) {
	t.Helper()
	s := &CoreServer{DataDir: t.TempDir()}
	recordsPeer(t, s, "EAnn")
	if _, err := s.keySetFor("EOwn"); err != nil {
		t.Fatal(err)
	}
	written := anHourAgo()
	remembersBothRecords(t, s, written)
	return s, written
}

func remembersNoDeviceKey(s *CoreServer) bool {
	return reflect.DeepEqual(s.messaging.opened, keysetfiles.Opened{})
}

func remembersBothRecords(t *testing.T, s *CoreServer, written time.Time) {
	t.Helper()
	lastWrittenAt(t, s.didcommPeersPath(), written)
	knows(t, s, "")
	if _, err := s.keySetFor("EOwn"); err != nil {
		t.Fatal(err)
	}
	if s.messaging.peers.from == nil {
		t.Fatal("a file left alone for an hour is not remembered once read")
	}
	if remembersNoDeviceKey(s) {
		t.Fatal("the key the messaging keysets are sealed under is not remembered once opened")
	}
}

// A record that has not changed is not read again. Shown by spoiling the bytes
// under an unchanged size and time, which nothing real does: a core that read
// the file would find it damaged.
func TestAMessagingRecordThatHasNotChangedIsNotReadAgain(t *testing.T) {
	s, written := aCoreThatRemembersBothRecords(t)
	path := s.didcommPeersPath()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), int(fi.Size())), 0o600); err != nil {
		t.Fatal(err)
	}
	lastWrittenAt(t, path, written)
	if !knows(t, s, "EAnn") || knows(t, s, "EBob") {
		t.Error("the peers list was not answered from memory")
	}
	if !holdsKeysFor(t, s, "EOwn") || holdsKeysFor(t, s, "EOther") {
		t.Error("which messaging keys are held was not answered")
	}
	if s.previousKeySetFor("EOwn") != nil {
		t.Error("a previous keyset was found where there is none")
	}
}

// What another process sharing the data directory writes is seen by the next
// question, and so is what this one writes.
func TestAMessagingRecordAnotherProcessChangesIsSeen(t *testing.T) {
	s, _ := aCoreThatRemembersBothRecords(t)
	other := &CoreServer{DataDir: s.DataDir}
	recordsPeer(t, other, "EBob")
	if _, err := other.keySetFor("EOther"); err != nil {
		t.Fatal(err)
	}
	if !knows(t, s, "EBob") || !knows(t, s, "EAnn") {
		t.Error("a peer another process recorded is not known")
	}
	if !holdsKeysFor(t, s, "EOther") {
		t.Error("keys another process made are not known")
	}
	recordsPeer(t, s, "ECat")
	if !knows(t, s, "ECat") || !knows(t, s, "EBob") {
		t.Error("a peer this process recorded is not known, or took another's place")
	}
}

// Every other way a file can come to say something else is seen as well.
func TestAMessagingRecordChangedInAnyOtherWayIsSeen(t *testing.T) {
	bob := func(t *testing.T) []byte {
		t.Helper()
		b, err := json.MarshalIndent(map[string]peerRecord{"EBob": {AID: "EBob", Endpoint: "https://ebob.example/didcomm"}}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for name, change := range map[string]func(t *testing.T, path string, written time.Time){
		"written in place, to the same size": func(t *testing.T, path string, _ time.Time) {
			if err := os.WriteFile(path, bob(t), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"written in place with an older time, as a copy that keeps times does": func(t *testing.T, path string, written time.Time) {
			if err := os.WriteFile(path, bob(t), 0o600); err != nil {
				t.Fatal(err)
			}
			lastWrittenAt(t, path, written.Add(-time.Hour))
		},
		"replaced by a file of the same size and time": func(t *testing.T, path string, written time.Time) {
			if err := atomicfile.Write(path, bob(t), 0o600); err != nil {
				t.Fatal(err)
			}
			lastWrittenAt(t, path, written)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, written := aCoreThatRemembersBothRecords(t)
			was, _ := os.Stat(s.didcommPeersPath())
			change(t, s.didcommPeersPath(), written)
			if now, _ := os.Stat(s.didcommPeersPath()); now.Size() != was.Size() {
				t.Fatalf("setup: the file went from %d to %d bytes", was.Size(), now.Size())
			}
			if knows(t, s, "EAnn") || !knows(t, s, "EBob") {
				t.Fatal("the peers list is still the one from before the change")
			}
		})
	}
	t.Run("removed", func(t *testing.T) {
		s, _ := aCoreThatRemembersBothRecords(t)
		if err := errors.Join(os.Remove(s.didcommPeersPath()), s.forgetKeySet("EOwn")); err != nil {
			t.Fatal(err)
		}
		if knows(t, s, "EAnn") || holdsKeysFor(t, s, "EOwn") {
			t.Fatal("a record that was removed is still answered")
		}
	})
	t.Run("damaged", func(t *testing.T) {
		s, _ := aCoreThatRemembersBothRecords(t)
		for _, path := range []string{s.didcommPeersPath(), s.didcommKeysPath()} {
			if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
				t.Fatal(err)
			}
			lastWrittenAt(t, path, anHourAgo().Add(-time.Hour))
		}
		for range 2 {
			if _, _, err := s.peerFor("EAnn"); !errors.Is(err, errRecordUnreadable) {
				t.Errorf("a damaged peers list: %v", err)
			}
			if _, err := s.hasKeySet("EOwn"); !errors.Is(err, coretypes.ErrKeysUnavailable) {
				t.Errorf("a damaged messaging key file: %v", err)
			}
		}
	})
}

// Who may read the file counts on its own.
func TestAMessagingRecordOfAnotherModeIsReadAgain(t *testing.T) {
	s, _ := aCoreThatRemembersBothRecords(t)
	if err := os.Chmod(s.didcommPeersPath(), 0o400); err != nil {
		t.Fatal(err)
	}
	knows(t, s, "EAnn")
	if now, _ := os.Stat(s.didcommPeersPath()); s.messaging.peers.from.Mode() != now.Mode() {
		t.Error("a peers list whose permissions changed was not read again")
	}
}

// A file replaced while it is being read is not remembered as the new one.
func TestAMessagingRecordReplacedWhileItIsReadIsNotRemembered(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record")
	write := func(what string) {
		t.Helper()
		if err := atomicfile.Write(path, []byte(what), 0o600); err != nil {
			t.Fatal(err)
		}
		lastWrittenAt(t, path, anHourAgo())
	}
	write("old")
	var k keptUntilChanged[string]
	if _, err := k.get(path, true, func() (string, error) {
		b, err := os.ReadFile(path)
		write("new")
		return string(b), err
	}); err != nil {
		t.Fatal(err)
	}
	if k.from != nil {
		t.Fatal("a copy of a file that changed during the reading is remembered")
	}
}

// A file written a moment ago is not remembered: it could be written again
// within the same tick of the filesystem's clock, and look the same.
func TestAMessagingRecordWrittenAMomentAgoIsNotRemembered(t *testing.T) {
	s := &CoreServer{DataDir: t.TempDir()}
	recordsPeer(t, s, "EAnn")
	now := time.Now()
	lastWrittenAt(t, s.didcommPeersPath(), now)
	if !knows(t, s, "EAnn") {
		t.Fatal("setup: EAnn is not known")
	}
	b, err := os.ReadFile(s.didcommPeersPath())
	if err != nil {
		t.Fatal(err)
	}
	b = bytes.ReplaceAll(b, []byte("EAnn"), []byte("EBob"))
	if err := os.WriteFile(s.didcommPeersPath(), b, 0o600); err != nil {
		t.Fatal(err)
	}
	lastWrittenAt(t, s.didcommPeersPath(), now)
	if !knows(t, s, "EBob") {
		t.Fatal("a second write in the same tick is not seen")
	}
}

// A caller that changes the list it was given and cannot save it has changed
// nothing that anybody else is told.
func TestAPeersListThatWasNotSavedIsNotAnswered(t *testing.T) {
	s, _ := aCoreThatRemembersBothRecords(t)
	didcommMu.Lock()
	peers, err := s.loadPeers()
	didcommMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	peers["EBob"] = peerRecord{AID: "EBob"}
	delete(peers, "EAnn")
	if knows(t, s, "EBob") || !knows(t, s, "EAnn") {
		t.Fatal("a change nobody saved is answered")
	}
}

// The private messaging keys are never kept in memory, whatever was asked.
func TestNoPrivateMessagingKeyIsRemembered(t *testing.T) {
	s, written := aCoreThatRemembersBothRecords(t)
	next, err := didcomm.GenerateKeySet("EOwn")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.replaceKeySetFor("EOwn", next); err != nil {
		t.Fatal(err)
	}
	remembersBothRecords(t, s, written)
	if _, err := s.keySetFor("EOwn"); err != nil {
		t.Fatal(err)
	}
	if s.previousKeySetFor("EOwn") == nil {
		t.Fatal("setup: no previous keyset")
	}
	holdsKeysFor(t, s, "EOwn")

	didcommMu.Lock()
	kept := fmt.Sprintf("%+v %s", s.messaging.peers.held, fmt.Sprintf("%s", s.messaging.opened))
	didcommMu.Unlock()
	raw, _, err := keysetfiles.Files{DataDir: s.DataDir}.Together()
	if err != nil {
		t.Fatal(err)
	}
	var sets map[string]json.RawMessage
	if err := json.Unmarshal(raw, &sets); err != nil {
		t.Fatal(err)
	}
	looked := 0
	for name, blob := range sets {
		var fields map[string]string
		if json.Unmarshal(blob, &fields) != nil {
			continue // the time a keyset was replaced
		}
		for field, value := range fields {
			if field == "aid" {
				continue
			}
			looked++
			if strings.Contains(kept, value) {
				t.Errorf("%s of %s is remembered", field, name)
			}
		}
	}
	if looked != 8 {
		t.Fatalf("setup: looked for %d private keys, not the four of each of two keysets", looked)
	}
}

// A lock forgets the peers list, and nothing is remembered while it lasts; an
// open identity remembers again.
func TestALockForgetsTheMessagingRecords(t *testing.T) {
	seedwraptest.ThisMachineCanProtectASeed(t)
	s, h := aGatedCore(t, t.TempDir())
	recordsPeer(t, s, "EAnn")
	if _, err := s.keySetFor("EOwn"); err != nil {
		t.Fatal(err)
	}
	remembersBothRecords(t, s, anHourAgo())
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/lock", "", true); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	nothing := func(when string) {
		t.Helper()
		didcommMu.Lock()
		defer didcommMu.Unlock()
		if s.messaging.peers.held != nil || !remembersNoDeviceKey(s) {
			t.Fatalf("the messaging records are remembered %s", when)
		}
	}
	nothing("after a lock")
	knows(t, s, "EAnn")
	holdsKeysFor(t, s, "EOwn")
	nothing("by a locked identity that was asked")
	if w := askTheLock(t, h, http.MethodPost, "/api/lock/unlock", aLogIn(80), true); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	remembersBothRecords(t, s, anHourAgo())
	s.Stop()
	nothing("after a stop")
	// A request still being answered while the server stops asks after that.
	knows(t, s, "EAnn")
	holdsKeysFor(t, s, "EOwn")
	nothing("by a stopping server that was asked")
}

// A restore into a running core is answered from at once. The peers list is the
// restored one. The restored messaging keys are added to those this device
// holds: removing one could leave a message nobody can open.
func TestARestoredMessagingRecordIsSeen(t *testing.T) {
	source := aPersonsOwnIdentity(t)
	recordsPeer(t, source, "EAnn")
	held, err := source.keySetFor("EOwn")
	if err != nil {
		t.Fatal(err)
	}
	archive := aPersonsArchive(t, source)

	fresh := aFreshPersonsDevice(t)
	recordsPeer(t, fresh, "EBob")
	if _, err := fresh.keySetFor("EOther"); err != nil {
		t.Fatal(err)
	}
	remembersBothRecords(t, fresh, anHourAgo())
	if w := restoreThrough(t, fresh, archive, sealTestMnemonic); w.Code != http.StatusOK {
		t.Fatalf("restore: %d %s", w.Code, w.Body)
	}
	if !knows(t, fresh, "EAnn") || knows(t, fresh, "EBob") {
		t.Error("the peers list is not the restored one")
	}
	if !holdsKeysFor(t, fresh, "EOwn") || !holdsKeysFor(t, fresh, "EOther") {
		t.Error("the restored messaging keys are not known, or one held here was lost")
	}
	if ks, err := fresh.keySetFor("EOwn"); err != nil || !ks.EdPub.Equal(held.EdPub) {
		t.Errorf("the restored identity is reached on other keys than it was: %v", err)
	}
	blob, _ := held.Marshal()
	holdsNoPrivateKeyOf(t, fresh.DataDir, blob)
	if left, _ := filepath.Glob(fresh.didcommPeersPath() + ".tmp*"); len(left) > 0 {
		t.Errorf("left behind: %v", left)
	}
}

// A caller that changes the peers list starts from the file, not from memory.
func TestAPeersListIsChangedFromTheMessagingRecordItself(t *testing.T) {
	s, _ := aCoreThatRemembersBothRecords(t)
	didcommMu.Lock()
	defer didcommMu.Unlock()
	s.messaging.peers.held = map[string]peerRecord{"EStale": {AID: "EStale"}}
	peers, err := s.loadPeers()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := peers["EAnn"]; !ok || len(peers) != 1 {
		t.Fatalf("the list to change came from memory: %v", peers)
	}
}
