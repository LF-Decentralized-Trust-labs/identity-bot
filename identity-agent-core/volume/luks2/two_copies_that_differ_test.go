package luks2_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	. "identity-agent-core/volume/luks2"
)

// A machine stopped between writing its two header copies, or part-way through
// one, is settled as cryptsetup settles it, and the result passes Check.
func TestTwoCopiesThatDifferAreSettledAsCryptsetupWould(t *testing.T) {
	b := newHeader(t, launchPassphrase)
	older := struct{ Region []byte }{bytes.Clone(b.Region)}
	b.Seqid++
	b.AddRecovery(t, []byte("the owners' recovery secret, 32 b"))
	newer := b

	for _, c := range []struct {
		name    string
		region  func() []byte
		want    []byte // the JSON area the settled header carries
		rewrote int
	}{
		{"the secondary written, the primary not", func() []byte {
			r := bytes.Clone(older.Region)
			copy(r[HeaderSize:2*HeaderSize], newer.Region[HeaderSize:2*HeaderSize])
			copy(r[2*HeaderSize:], newer.Region[2*HeaderSize:])
			return r
		}, newer.Region[binaryHeaderSize:HeaderSize], 0},
		{"the primary torn", func() []byte {
			r := bytes.Clone(newer.Region)
			r[100] ^= 1
			return r
		}, newer.Region[binaryHeaderSize:HeaderSize], 0},
		{"the secondary torn", func() []byte {
			r := bytes.Clone(newer.Region)
			r[HeaderSize+binaryHeaderSize+3] ^= 1
			return r
		}, newer.Region[binaryHeaderSize:HeaderSize], HeaderSize},
		{"equal sequence numbers: the primary", func() []byte {
			r := bytes.Clone(newer.Region)
			copy(r[HeaderSize+binaryHeaderSize:2*HeaderSize], older.Region[HeaderSize+binaryHeaderSize:2*HeaderSize])
			binary.BigEndian.PutUint64(r[HeaderSize+offSeqID:], newer.Seqid)
			resum(r[HeaderSize : 2*HeaderSize])
			return r
		}, newer.Region[binaryHeaderSize:HeaderSize], HeaderSize},
	} {
		t.Run(c.name, func(t *testing.T) {
			region := c.region()
			if _, err := Check(region); err == nil {
				t.Fatal("the damaged header passed the check, so this proves nothing")
			}
			fixed, at, err := MatchingCopies(region)
			if err != nil || at != c.rewrote {
				t.Fatalf("rewrote %d, %v; want %d", at, err, c.rewrote)
			}
			if _, err := Check(fixed); err != nil {
				t.Fatalf("the settled header is refused: %v", err)
			}
			if !bytes.Equal(fixed[binaryHeaderSize:HeaderSize], c.want) {
				t.Fatal("the settled header is not the copy cryptsetup would use")
			}
		})
	}

	if _, at, _ := MatchingCopies(newer.Region); at != -1 {
		t.Fatal("matching copies were rewritten")
	}
	both := bytes.Clone(newer.Region)
	both[100] ^= 1
	both[HeaderSize+100] ^= 1
	if _, at, _ := MatchingCopies(both); at != -1 {
		t.Fatal("a header with no valid copy was rewritten")
	}
}
