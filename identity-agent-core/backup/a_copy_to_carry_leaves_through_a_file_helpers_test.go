package backup

import (
	"bytes"
	"testing"
)

// theBytesOf reads a copy to carry whole, as whoever is handed it receives
// it, and closes it.
func theBytesOf(t *testing.T, c *ACopyToCarry) []byte {
	t.Helper()
	defer c.Close()
	var sent bytes.Buffer
	if n, err := c.WriteTo(&sent); err != nil || n != c.Size {
		t.Fatalf("the copy was not read whole: %d of %d bytes, %v", n, c.Size, err)
	}
	return sent.Bytes()
}

// checkTheOwnersCopyInBytes is checkTheOwnersCopy on an archive held whole.
func checkTheOwnersCopyInBytes(raw []byte, signer ArchiveSigner) error {
	return checkTheOwnersCopy(&archiveInMemory{raw: raw}, signer)
}
