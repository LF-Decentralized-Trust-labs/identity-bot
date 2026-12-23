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
