package remote

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// AN ARCHIVE IS SENT AS IT IS READ.
//
// An archive is as large as what its Identity Agent holds. So a store is
// handed something to read and how long it is, and sends it a piece at a
// time, never the archive held whole.
//
// It can be read from its beginning more than once: a store that signs its
// request over a digest of the body reads it once for the digest and once to
// send, and one whose request is made again reads it again.

// Archive is an archive to send.
type Archive interface {
	// Size is how many bytes it is.
	Size() int64
	// Open gives its bytes from their beginning. Whoever opens it closes it.
	Open() (io.ReadCloser, error)
}

// InMemory is an archive already held as bytes.
func InMemory(data []byte) Archive { return inMemory(data) }

type inMemory []byte

func (a inMemory) Size() int64 { return int64(len(a)) }

func (a inMemory) Open() (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(a)), nil
}

// ReadAll reads an archive whole, for a stand-in that keeps what it is sent.
func ReadAll(a Archive) ([]byte, error) {
	r, err := a.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// copyTheArchive writes an archive to w a piece at a time, and refuses one
// that was not as long as it said.
func copyTheArchive(w io.Writer, a Archive) error {
	r, err := a.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	n, err := io.CopyBuffer(struct{ io.Writer }{w}, r, make([]byte, 256<<10))
	if err != nil {
		return err
	}
	if n != a.Size() {
		return fmt.Errorf("the archive was %d bytes and said it was %d", n, a.Size())
	}
	return nil
}

// sha256HexOf reads an archive once for its SHA-256 digest, in hex. SHA-256
// is what these stores' own protocols ask for.
func sha256HexOf(a Archive) (string, error) {
	h := sha256.New()
	if err := copyTheArchive(h, a); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
