package remote

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// anArchiveWhoseLineFails is read to its half and then fails.
type anArchiveWhoseLineFails struct{ n int }

func (f anArchiveWhoseLineFails) Size() int64 { return int64(f.n) }
func (f anArchiveWhoseLineFails) Open() (io.ReadCloser, error) {
	return io.NopCloser(io.MultiReader(bytes.NewReader(make([]byte, f.n/2)), theLineFails{})), nil
}

type theLineFails struct{}

func (theLineFails) Read([]byte) (int, error) { return 0, errors.New("the line failed") }

// anSFTPServerOver answers a store that writes into the folder it names, over
// a real connection on this machine.
func anSFTPServerOver(t *testing.T) Backend {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	conf := &ssh.ServerConfig{PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) { return nil, nil }}
	conf.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for r := range rs {
							r.Reply(r.Type == "subsystem", nil)
						}
					}()
					s, err := sftp.NewServer(ch)
					if err != nil {
						ch.Close()
						continue
					}
					go func() { s.Serve(); ch.Close() }()
				}
			}()
		}
	}()
	b, err := NewSFTPBackend(DestinationConfig{RemoteURL: "sftp://" + l.Addr().String() + filepath.ToSlash(t.TempDir())},
		CredentialSecrets{Username: "made-up", Password: "made-up"})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An archive whose line fails half way is never at an archive's name on a
// store reached over SFTP: the newest a restore would take is still the last
// whole one, and nothing of the one cut short stays.
func TestAnArchiveCutShortOverSFTPIsNeverAtAnArchivesName(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("the server in this test serves this machine's own paths, which a store's URL does not carry on Windows")
	}
	b := anSFTPServerOver(t)
	dir := b.(*sftpBackend).basePath
	ctx := context.Background()

	whole := make([]byte, 700001)
	rand.Read(whole)
	if err := b.Push(ctx, "x/backup-full-1.iab", InMemory(whole)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "x", "backup-full-1.iab")); !bytes.Equal(got, whole) {
		t.Fatal("the archive that was sent whole is not what the store holds")
	}

	if err := b.Push(ctx, "x/backup-full-2.iab", anArchiveWhoseLineFails{1 << 20}); err == nil {
		t.Fatal("an archive whose line failed was taken as sent")
	}
	if fi, err := os.Stat(filepath.Join(dir, "x", "backup-full-2.iab")); err == nil {
		t.Fatalf("an archive cut short stands at an archive's name, %d bytes", fi.Size())
	}
	if newest, err := LatestArchiveKey(ctx, b, "x"); err != nil || newest != "x/backup-full-1.iab" {
		t.Fatalf("the newest a restore takes is %q (%v), want the last whole one", newest, err)
	}
	if left := whatIsIn(t, filepath.Join(dir, "x")); len(left) != 1 {
		t.Fatalf("the store holds %v, want only the whole archive", left)
	}

	// What a run that never ended left is removed by the next.
	if err := os.WriteFile(filepath.Join(dir, "x", whileItArrives("backup-full-0.iab")), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Push(ctx, "x/backup-full-3.iab", InMemory(whole)); err != nil {
		t.Fatal(err)
	}
	left := whatIsIn(t, filepath.Join(dir, "x"))
	if strings.Join(left, " ") != "backup-full-1.iab backup-full-3.iab" {
		t.Fatalf("the store holds %v, want the two whole archives", left)
	}
	// One of a name that is taken replaces it.
	other := append([]byte("another"), whole...)
	if err := b.Push(ctx, "x/backup-full-3.iab", InMemory(other)); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "x", "backup-full-3.iab")); !bytes.Equal(got, other) {
		t.Fatal("an archive sent under a name that was taken did not replace it")
	}
}

func whatIsIn(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// A store that answers with a permanent redirect is sent the archive again,
// from its beginning, where it was sent to.
func TestAStoreThatRedirectsIsSentTheArchiveWhereItPoints(t *testing.T) {
	var got []byte
	end := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	defer end.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, end.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer front.Close()

	b, err := NewWebDAVBackend(DestinationConfig{RemoteURL: front.URL}, CredentialSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	whole := make([]byte, 300001)
	rand.Read(whole)
	if err := b.Push(context.Background(), "x/backup-full-1.iab", InMemory(whole)); err != nil {
		t.Fatalf("a store behind a permanent redirect: %v", err)
	}
	if !bytes.Equal(got, whole) {
		t.Fatalf("where it pointed was sent %d bytes, want the archive's %d", len(got), len(whole))
	}
}

// A store that accepts a connection and never answers is given up once
// nothing has moved for as long as a store may stand still, with an error,
// and is not waited on without end.
func TestAStoreThatAcceptsAndNeverAnswersIsGivenUp(t *testing.T) {
	was := aStoreStandsStillFor
	aStoreStandsStillFor = 400 * time.Millisecond
	t.Cleanup(func() { aStoreStandsStillFor = was })

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	held := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held <- c // kept open, and never written to
		}
	}()
	t.Cleanup(func() {
		for {
			select {
			case c := <-held:
				c.Close()
			default:
				return
			}
		}
	})

	b, err := NewSFTPBackend(DestinationConfig{RemoteURL: "sftp://" + l.Addr().String() + "/backups"},
		CredentialSecrets{Username: "made-up", Password: "made-up"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- b.Push(context.Background(), "x/backup-full-1.iab", InMemory([]byte("an archive"))) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a store that never answered took the archive")
		}
	case <-time.After(20 * time.Second):
		t.Fatal("a store that never answers is waited on without end")
	}
}

// A connection on which bytes go on moving one way is not given up while
// the other way waits: only one on which nothing moves at all.
func TestAConnectionIsGivenUpOnlyWhenNothingMovesEitherWay(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	line := &movesOrIsGivenUp{Conn: near, still: 300 * time.Millisecond}
	line.moved()
	go io.Copy(io.Discard, far)

	// A read waits while writing goes on for longer than it may stand still.
	read := make(chan error, 1)
	go func() {
		_, err := line.Read(make([]byte, 1))
		read <- err
	}()
	for began := time.Now(); time.Since(began) < 900*time.Millisecond; {
		if _, err := line.Write([]byte("moving")); err != nil {
			t.Fatalf("a connection that moves was given up: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	select {
	case err := <-read:
		t.Fatalf("the read was ended while the connection moved: %v", err)
	default:
	}
	// Then nothing moves, and it ends.
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("a read on a connection that stood still returned without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a connection on which nothing moves was never given up")
	}
}
