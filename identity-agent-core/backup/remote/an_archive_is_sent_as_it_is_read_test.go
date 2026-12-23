package remote

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
)

// whatAStoreWasSent stands where a store's line would be and keeps the one
// request that stores an archive.
type whatAStoreWasSent struct {
	body   []byte
	length int64
	header http.Header
}

func (w *whatAStoreWasSent) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPut {
		w.body, _ = io.ReadAll(r.Body)
		w.length, w.header = r.ContentLength, r.Header.Clone()
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
}

// anArchiveOpenedEachTime counts how often it is read from its beginning.
type anArchiveOpenedEachTime struct {
	data   []byte
	opened int
}

func (a *anArchiveOpenedEachTime) Size() int64 { return int64(len(a.data)) }
func (a *anArchiveOpenedEachTime) Open() (io.ReadCloser, error) {
	a.opened++
	return io.NopCloser(bytes.NewReader(a.data)), nil
}

// Each store that is sent a request over the web is sent the archive's own
// bytes, as one body whose length is said, read from what it was given. S3
// signs its request over the digest of those bytes.
func TestEachWebStoreIsSentTheArchiveAsItIsRead(t *testing.T) {
	data := make([]byte, 300_007)
	rand.Read(data)
	sum := sha256.Sum256(data)
	creds := CredentialSecrets{AccessKey: "QUtFWQ==", SecretKey: "secret", AccountName: "account"}
	for name, c := range map[string]struct {
		make  func() (Backend, error)
		reads int
	}{
		"s3": {func() (Backend, error) {
			return NewS3Backend(DestinationConfig{Bucket: "b", Endpoint: "https://store.example"}, creds)
		}, 2},
		"gcs":   {func() (Backend, error) { return NewGCSBackend(DestinationConfig{Bucket: "b"}, creds) }, 1},
		"azure": {func() (Backend, error) { return NewAzureBackend(DestinationConfig{Prefix: "container"}, creds) }, 1},
		"webdav": {func() (Backend, error) {
			return NewWebDAVBackend(DestinationConfig{RemoteURL: "https://store.example"}, creds)
		}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := c.make()
			if err != nil {
				t.Fatal(err)
			}
			sent := &whatAStoreWasSent{}
			client := &http.Client{Transport: sent}
			switch be := b.(type) {
			case *s3Backend:
				be.client = client
			case *gcsBackend:
				be.client = client
			case *azureBackend:
				be.client = client
			case *webdavBackend:
				be.client = client
			}
			archive := &anArchiveOpenedEachTime{data: data}
			if err := b.Push(context.Background(), "an-identity/backup-full-1.iab", archive); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(sent.body, data) {
				t.Fatalf("the store was sent %d bytes that are not the archive's %d", len(sent.body), len(data))
			}
			if sent.length != int64(len(data)) {
				t.Fatalf("the request said it was %d bytes", sent.length)
			}
			if archive.opened != c.reads {
				t.Fatalf("the archive was read %d times, want %d", archive.opened, c.reads)
			}
			if name == "s3" && sent.header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
				t.Fatalf("the request is signed over %q, which is not the digest of what was sent",
					sent.header.Get("X-Amz-Content-Sha256"))
			}
		})
	}
}

// An archive that is not as long as it said is refused, not stored short.
func TestAnArchiveShorterThanItSaidIsNotCopied(t *testing.T) {
	short := &saysItIsLonger{anArchiveOpenedEachTime{data: []byte("sealed")}}
	if err := copyTheArchive(io.Discard, short); err == nil {
		t.Fatal("an archive shorter than it said was copied")
	}
}

type saysItIsLonger struct{ anArchiveOpenedEachTime }

func (s *saysItIsLonger) Size() int64 { return int64(len(s.data)) + 1 }
