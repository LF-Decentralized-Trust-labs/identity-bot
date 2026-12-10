package luks2

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// TWO HEADER COPIES THAT DIFFER.
//
// A header change is written one copy at a time, so a machine stopped between
// the two leaves copies that differ, or one copy torn. Check refuses either.
// cryptsetup settles it by taking the valid copy, or of two valid copies the
// one with the higher sequence number (the primary where they are equal), and
// writing it over the other. MatchingCopies does the same in memory, with
// "valid" meaning a binary header this software accepts (so a copy carrying a
// label is not valid here, though cryptsetup would take it): it returns the
// region with the other copy rewritten from the chosen one, for the caller to
// check with Check and only then write.

// MatchingCopies returns region with both header copies made from the chosen
// one, and the offset of the copy it rewrote. It changes
// nothing, and returns -1, where the copies already match or neither is valid.
func MatchingCopies(region []byte) ([]byte, int, error) {
	if len(region) != DataOffset {
		return nil, -1, fmt.Errorf("the header region is %d bytes, want %d", len(region), DataOffset)
	}
	p, perr := checkBinary(region[0:HeaderSize], 0)
	s, serr := checkBinary(region[HeaderSize:2*HeaderSize], HeaderSize)
	from, to := -1, -1
	switch {
	case perr == nil && serr == nil:
		if p.seqid == s.seqid && bytes.Equal(region[binaryHeaderSize:HeaderSize], region[HeaderSize+binaryHeaderSize:2*HeaderSize]) {
			return region, -1, nil
		}
		if s.seqid > p.seqid {
			from, to = HeaderSize, 0
		} else {
			from, to = 0, HeaderSize
		}
	case perr == nil:
		from, to = 0, HeaderSize
	case serr == nil:
		from, to = HeaderSize, 0
	default:
		return region, -1, nil
	}
	out := bytes.Clone(region)
	dst := out[to : to+HeaderSize]
	copy(dst, region[from:from+HeaderSize])
	if to == 0 {
		copy(dst[offMagic:offVersion], magic1st)
	} else {
		copy(dst[offMagic:offVersion], magic2nd)
	}
	binary.BigEndian.PutUint64(dst[offHdrOffset:], uint64(to))
	clear(dst[offCsum : offCsum+64])
	d := sha256.New()
	d.Write(dst[:binaryHeaderSize])
	d.Write(dst[binaryHeaderSize:HeaderSize])
	copy(dst[offCsum:], d.Sum(nil))
	return out, to, nil
}
