package luks2

import (
	"crypto/aes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/xts"
)

// ErrWrongKey is the answer when a keyslot does not open with the key given:
// the key the slot holds does not match the header's digest.
var ErrWrongKey = errors.New("the key given does not open this keyslot")

// Unwrap recovers the volume key from one keyslot of a checked header, with
// passphrase.
//
// It is the keyslot retrieval of on-disk format section 4.3, done here rather
// than by cryptsetup, so that the only keyslot read is one Check accepted:
// argon2id over the passphrase and the slot's salt gives the area key; the
// area is decrypted with aes-xts-plain64 in 512-byte sectors, the IV counting
// from the area's start; the anti-forensic stripes are merged with sha256; and
// the result is the volume key only if it matches the digest. A key that does
// not match is ErrWrongKey, and nothing else is tried.
func Unwrap(h *Header, slot string, passphrase []byte) ([]byte, error) {
	k, ok := h.meta.Keyslots[slot]
	if !ok {
		return nil, fmt.Errorf("the header has no keyslot %s", slot)
	}
	salt, _ := base64.StdEncoding.Strict().DecodeString(k.KDF.Salt)
	areaKey := argon2.IDKey(passphrase, salt, uint32(k.KDF.Time), uint32(k.KDF.Memory), uint8(k.KDF.CPUs), VolumeKeySize)
	defer clear(areaKey)

	off, _ := uint64String(k.Area.Offset)
	stripes := make([]byte, afSectors*SectorSize)
	defer clear(stripes)
	copy(stripes, h.Region[off:off+uint64(len(stripes))])

	c, err := xts.NewCipher(aes.NewCipher, areaKey)
	if err != nil {
		return nil, fmt.Errorf("keyslot %s's area key: %w", slot, err)
	}
	for i := 0; i < afSectors; i++ {
		s := stripes[i*SectorSize : (i+1)*SectorSize]
		c.Decrypt(s, s, uint64(i))
	}

	key := afMerge(stripes, VolumeKeySize, afStripes)
	if err := h.matchesDigest(key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// MatchesDigest reports whether key is this header's volume key.
func (h *Header) MatchesDigest(key []byte) bool { return h.matchesDigest(key) == nil }

func (h *Header) matchesDigest(key []byte) error {
	d := h.meta.Digests["0"]
	salt, _ := base64.StdEncoding.Strict().DecodeString(d.Salt)
	want, _ := base64.StdEncoding.Strict().DecodeString(d.Digest)
	got := pbkdf2.Key(key, salt, d.Iterations, len(want), sha256.New)
	if len(key) != VolumeKeySize || subtle.ConstantTimeCompare(got, want) != 1 {
		return ErrWrongKey
	}
	return nil
}

// afSectors is the split key's length in 512-byte sectors, as cryptsetup
// reads it (AF_split_sectors).
const afSectors = (afBytes + SectorSize - 1) / SectorSize

// afMerge is the LUKS1 anti-forensic merge (cryptsetup lib/luks1/af.c): each
// stripe but the last is XORed into a running block that is then diffused,
// and the last stripe XORed with that block is the key.
func afMerge(src []byte, blockSize, stripes int) []byte {
	buf := make([]byte, blockSize)
	defer clear(buf)
	for i := 0; i < stripes-1; i++ {
		xorInto(buf, src[i*blockSize:(i+1)*blockSize])
		diffuse(buf)
	}
	out := make([]byte, blockSize)
	copy(out, src[(stripes-1)*blockSize:stripes*blockSize])
	xorInto(out, buf)
	return out
}

// diffuse hashes buf in digest-sized pieces, each prefixed with its index as a
// big-endian 32-bit number, and a short last piece truncated.
func diffuse(buf []byte) {
	var iv [4]byte
	for i, start := 0, 0; start < len(buf); i, start = i+1, start+sha256.Size {
		end := min(start+sha256.Size, len(buf))
		binary.BigEndian.PutUint32(iv[:], uint32(i))
		d := sha256.New()
		d.Write(iv[:])
		d.Write(buf[start:end])
		copy(buf[start:end], d.Sum(nil))
	}
}

func xorInto(dst, src []byte) {
	for i := range dst {
		dst[i] ^= src[i]
	}
}
