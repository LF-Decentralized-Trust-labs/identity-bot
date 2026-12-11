// Package luks2test writes LUKS2 header regions for tests: the shape the
// luks2 package accepts, built the way this software's luksFormat call builds
// it, and changed one rule at a time.
//
// It is a second, independent implementation of the on-disk format (the LUKS2
// On-Disk Format Specification, version 1.1.4), written from the writer's
// side, so that the reader in package luks2 is tested against something other
// than itself. Both are held to cryptsetup's own output by the luks2 package's
// test against real cryptsetup. It is for tests only.
package luks2test

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strconv"
	"testing"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/xts"

	"identity-agent-core/volume/luks2"
)

// The binary header's fields (on-disk format figure 2), big-endian.
const (
	BinaryHeaderSize = 4096
	JSONAreaSize     = luks2.HeaderSize - BinaryHeaderSize
	OffVersion       = 6
	OffHdrSize       = 8
	OffSeqID         = 16
	OffLabel         = 24
	OffCsumAlg       = 72
	OffSalt          = 104
	OffUUID          = 168
	OffHdrOffset     = 256
	OffCsum          = 448
	OffPad4096       = 512
)

// The keyslot area's contents (on-disk format section 2.3, cryptsetup's
// AF_split_sectors and allocation).
const (
	Stripes   = 4000
	SaltSize  = 32
	AFSectors = (luks2.VolumeKeySize*Stripes + luks2.SectorSize - 1) / luks2.SectorSize
	AreaSize  = (luks2.VolumeKeySize*Stripes + 4095) / 4096 * 4096
	PadTo     = 8
)

// UUID is the volume UUID every header here carries.
const UUID = "4e3adb77-07f5-483b-8d20-358369b68784"

// Header is a header region under construction.
type Header struct {
	VolumeKey []byte
	Meta      map[string]any
	Region    []byte
	Seqid     uint64
}

// B64 is standard base64.
func B64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Random is n random bytes.
func Random(tb testing.TB, n int) []byte {
	tb.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		tb.Fatal(err)
	}
	return b
}

// New formats a header holding a fresh volume key under passphrase in the
// launch slot.
func New(tb testing.TB, passphrase []byte) *Header {
	tb.Helper()
	h := &Header{VolumeKey: Random(tb, luks2.VolumeKeySize), Seqid: 3, Region: make([]byte, luks2.DataOffset)}
	digestSalt := Random(tb, SaltSize)
	h.Meta = map[string]any{
		"keyslots": map[string]any{},
		"tokens":   map[string]any{},
		"segments": map[string]any{"0": map[string]any{
			"type": "crypt", "offset": strconv.Itoa(luks2.DataOffset), "size": "dynamic",
			"iv_tweak": "0", "encryption": luks2.Cipher, "sector_size": luks2.SectorSize,
		}},
		"digests": map[string]any{"0": map[string]any{
			"type": "pbkdf2", "keyslots": []any{}, "segments": []any{"0"}, "hash": "sha256",
			"iterations": 1000, "salt": B64(digestSalt),
			"digest": B64(Digest(h.VolumeKey, digestSalt, 1000)),
		}},
		"config": map[string]any{"json_size": strconv.Itoa(JSONAreaSize), "keyslots_size": strconv.Itoa(luks2.KeyslotsSize)},
	}
	h.AddSlot(tb, luks2.LaunchSlot, passphrase, 2*luks2.HeaderSize)
	h.Write(tb)
	return h
}

// Digest is the PBKDF2-SHA256 key digest (on-disk format section 3.4).
func Digest(key, salt []byte, iterations int) []byte {
	return pbkdf2.Key(key, salt, iterations, 32, sha256.New)
}

// AddSlot writes a keyslot holding the volume key under passphrase at offset.
// Call Write afterwards.
func (h *Header) AddSlot(tb testing.TB, name string, passphrase []byte, offset int) {
	tb.Helper()
	salt := Random(tb, SaltSize)
	areaKey := argon2.IDKey(passphrase, salt, luks2.KDFTime, luks2.KDFMemoryKiB, luks2.KDFThreads, luks2.VolumeKeySize)
	area := Split(tb, h.VolumeKey)
	c, err := xts.NewCipher(aes.NewCipher, areaKey)
	if err != nil {
		tb.Fatal(err)
	}
	for i := 0; i < AFSectors; i++ {
		s := area[i*luks2.SectorSize : (i+1)*luks2.SectorSize]
		c.Encrypt(s, s, uint64(i))
	}
	copy(h.Region[offset:], area)
	h.Obj("keyslots")[name] = map[string]any{
		"type": "luks2", "key_size": luks2.VolumeKeySize,
		"af": map[string]any{"type": "luks1", "stripes": Stripes, "hash": "sha256"},
		"area": map[string]any{"type": "raw", "offset": strconv.Itoa(offset), "size": strconv.Itoa(AreaSize),
			"encryption": luks2.Cipher, "key_size": luks2.VolumeKeySize},
		"kdf": map[string]any{"type": "argon2id", "time": luks2.KDFTime, "memory": luks2.KDFMemoryKiB,
			"cpus": luks2.KDFThreads, "salt": B64(salt)},
	}
	d := h.Obj("digests", "0")
	d["keyslots"] = append(d["keyslots"].([]any), name)
}

// AddRecovery adds the recovery slot holding the volume key under secret, and
// its record, as adoption does, and writes the header.
func (h *Header) AddRecovery(tb testing.TB, secret []byte) {
	tb.Helper()
	h.AddSlot(tb, luks2.RecoverySlot, secret, 2*luks2.HeaderSize+AreaSize)
	owners := make([]any, PadTo)
	for i := range owners {
		owners[i] = map[string]any{"epk_b64": B64(Random(tb, 32)), "wrapped_b64": B64(Random(tb, 48)), "nonce_b64": B64(Random(tb, 12)), "owner_bytes_b64": B64(Random(tb, 32))}
	}
	h.Meta["tokens"] = map[string]any{"0": map[string]any{
		"type": luks2.RecoveryTokenType, "keyslots": []any{luks2.RecoverySlot}, "owners": owners,
	}}
	h.Write(tb)
}

// Split is the LUKS1 anti-forensic split (cryptsetup lib/luks1/af.c AF_split):
// random stripes folded through a diffused running block, the last stripe
// chosen so that merging them gives key. The result is AFSectors sectors.
func Split(tb testing.TB, key []byte) []byte {
	tb.Helper()
	out := make([]byte, AFSectors*luks2.SectorSize)
	buf := make([]byte, len(key))
	for i := 0; i < Stripes-1; i++ {
		stripe := out[i*len(key) : (i+1)*len(key)]
		copy(stripe, Random(tb, len(key)))
		for j := range buf {
			buf[j] ^= stripe[j]
		}
		diffuse(buf)
	}
	last := out[(Stripes-1)*len(key) : Stripes*len(key)]
	for j := range last {
		last[j] = key[j] ^ buf[j]
	}
	return out
}

func diffuse(buf []byte) {
	var iv [4]byte
	for i, start := 0, 0; start < len(buf); i, start = i+1, start+sha256.Size {
		end := min(start+sha256.Size, len(buf))
		binary.BigEndian.PutUint32(iv[:], uint32(i))
		d := sha256.Sum256(append(iv[:], buf[start:end]...))
		copy(buf[start:end], d[:])
	}
}

// Write serialises the metadata into both header copies.
func (h *Header) Write(tb testing.TB) {
	tb.Helper()
	text := h.Text(tb)
	h.WriteText(tb, text, text)
}

// Text is the metadata as JSON.
func (h *Header) Text(tb testing.TB) []byte {
	tb.Helper()
	text, err := json.Marshal(h.Meta)
	if err != nil {
		tb.Fatal(err)
	}
	return text
}

// WriteText writes the given JSON texts into the primary and secondary copies.
func (h *Header) WriteText(tb testing.TB, primary, secondary []byte) {
	tb.Helper()
	for i, text := range [][]byte{primary, secondary} {
		at := i * luks2.HeaderSize
		hdr := h.Region[at : at+luks2.HeaderSize]
		clear(hdr)
		if i == 0 {
			copy(hdr, "LUKS\xba\xbe")
		} else {
			copy(hdr, "SKUL\xba\xbe")
		}
		binary.BigEndian.PutUint16(hdr[OffVersion:], 2)
		binary.BigEndian.PutUint64(hdr[OffHdrSize:], luks2.HeaderSize)
		binary.BigEndian.PutUint64(hdr[OffSeqID:], h.Seqid)
		copy(hdr[OffCsumAlg:], "sha256")
		copy(hdr[OffSalt:OffUUID], Random(tb, 64))
		copy(hdr[OffUUID:], UUID)
		binary.BigEndian.PutUint64(hdr[OffHdrOffset:], uint64(at))
		copy(hdr[BinaryHeaderSize:], text)
		Resum(hdr)
	}
}

// Resum recomputes one header copy's checksum: sha256 over the binary header
// with the checksum zeroed, then the JSON area.
func Resum(hdr []byte) {
	clear(hdr[OffCsum : OffCsum+64])
	d := sha256.New()
	d.Write(hdr[:luks2.HeaderSize])
	copy(hdr[OffCsum:], d.Sum(nil))
}

// Obj is the metadata object at a path of member names.
func (h *Header) Obj(path ...string) map[string]any {
	m := h.Meta
	for _, p := range path {
		m = m[p].(map[string]any)
	}
	return m
}

// WithAnUnencryptedKeyslot rewrites a header region so that its launch keyslot
// area holds key split but not encrypted (cipher_null), with the digest made
// for key, and both copies' checksums correct.
func WithAnUnencryptedKeyslot(tb testing.TB, region, key []byte) []byte {
	tb.Helper()
	out := append([]byte(nil), region...)
	text := out[BinaryHeaderSize:luks2.HeaderSize]
	for i, c := range text {
		if c == 0 {
			text = text[:i]
			break
		}
	}
	h := &Header{Region: out}
	if err := json.Unmarshal(text, &h.Meta); err != nil {
		tb.Fatal(err)
	}
	slot := h.Obj("keyslots", luks2.LaunchSlot)
	slot["area"].(map[string]any)["encryption"] = "cipher_null-ecb"
	off, _ := strconv.Atoi(slot["area"].(map[string]any)["offset"].(string))
	copy(out[off:], Split(tb, key))
	d := h.Obj("digests", "0")
	salt := Random(tb, SaltSize)
	d["salt"], d["iterations"], d["digest"] = B64(salt), 1000, B64(Digest(key, salt, 1000))
	newText := h.Text(tb)
	for _, at := range []int{0, luks2.HeaderSize} {
		hdr := out[at : at+luks2.HeaderSize]
		clear(hdr[BinaryHeaderSize:])
		copy(hdr[BinaryHeaderSize:], newText)
		Resum(hdr)
	}
	return out
}

// Load reads a header region back into a Header holding volumeKey, so a test
// can change it further.
func Load(tb testing.TB, region, volumeKey []byte) *Header {
	tb.Helper()
	h := &Header{VolumeKey: volumeKey, Region: append([]byte(nil), region...), Seqid: 3}
	text := h.Region[BinaryHeaderSize:luks2.HeaderSize]
	for i, c := range text {
		if c == 0 {
			text = text[:i]
			break
		}
	}
	if err := json.Unmarshal(text, &h.Meta); err != nil {
		tb.Fatal(err)
	}
	h.Seqid = binary.BigEndian.Uint64(h.Region[OffSeqID:])
	return h
}

// AddRecoveryTo adds the recovery slot, holding volumeKey under secret, and
// the given record as token 0, to a header region, as cryptsetup's luksAddKey
// and token import do, and returns the new region.
func AddRecoveryTo(tb testing.TB, region, volumeKey, secret, record []byte) []byte {
	tb.Helper()
	h := Load(tb, region, volumeKey)
	h.AddSlot(tb, luks2.RecoverySlot, secret, 2*luks2.HeaderSize+AreaSize)
	var tok any
	if err := json.Unmarshal(record, &tok); err != nil {
		tb.Fatal(err)
	}
	h.Meta["tokens"] = map[string]any{"0": tok}
	h.Seqid++
	h.Write(tb)
	return h.Region
}
