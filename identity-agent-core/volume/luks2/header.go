package luks2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
)

// ErrNotOurs wraps every refusal: the device does not carry a volume header of
// the shape this software formats.
var ErrNotOurs = errors.New("the data device does not carry a volume this software made")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotOurs, fmt.Sprintf(format, args...))
}

// Header is a checked LUKS2 header region: bytes [0, DataOffset) of the data
// device, exactly as read, and what was parsed from them. Only a Header that
// Check accepted is ever returned.
type Header struct {
	// Region is the whole header region as read: both header copies and the
	// keyslot area. It is the copy the machine uses from then on.
	Region []byte
	// UUID is the volume's UUID from the binary header.
	UUID string

	meta metadata
}

// Slots names the keyslots the header carries, in order.
func (h *Header) Slots() []string {
	s := make([]string, 0, len(h.meta.Keyslots))
	for k := range h.meta.Keyslots {
		s = append(s, k)
	}
	sort.Strings(s)
	return s
}

// HasRecovery reports whether the header carries the owners' recovery slot and
// its record (Check accepts the one only with the other).
func (h *Header) HasRecovery() bool {
	_, ok := h.meta.Keyslots[RecoverySlot]
	return ok
}

// Read reads the header region of a device of deviceSize bytes and checks it.
func Read(r io.ReaderAt, deviceSize int64) (*Header, error) {
	if deviceSize < DataOffset+1<<20 || deviceSize%SectorSize != 0 {
		return nil, refuse("the device is %d bytes, which cannot hold this software's volume", deviceSize)
	}
	region := make([]byte, DataOffset)
	if n, err := r.ReadAt(region, 0); n != len(region) {
		return nil, fmt.Errorf("could not read the volume header: %w", err)
	}
	return Check(region)
}

// Check checks a header region and returns it as a Header, or refuses it.
//
// The rules, each against what this software formats (luks2.go):
//
//   - Binary headers (on-disk format section 2.1): the primary at 0 and the
//     secondary at HeaderSize, each with its magic, version 2, hdr_size
//     HeaderSize, hdr_offset its own position, csum_alg sha256 and a correct
//     checksum over the binary header and the JSON area; label and subsystem
//     empty; a well-formed UUID; every padding byte zero. The two copies carry
//     the same seqid, UUID and JSON area.
//   - JSON area (section 2.2): one zero-terminated JSON object, zero after it;
//     every member name lowercase ASCII as written (or a canonical number),
//     none twice; nesting and size bounded; no member this software does not
//     write (sections 3.2 to 3.6, decoded strictly).
//   - Keyslots (section 3.2): the launch slot, and the recovery slot only
//     with its record; each luks2, a 64-byte key, AF luks1 with 4000 stripes
//     and sha256, a raw area encrypted with aes-xts-plain64 under a 64-byte
//     key, inside the keyslot area, of the size the key needs, not overlapping
//     another; KDF argon2id at exactly the costs this software writes, with a
//     32-byte salt.
//   - Segments (section 3.3): exactly one, crypt, at DataOffset, dynamic size,
//     IV tweak 0, aes-xts-plain64, 512-byte sectors, no integrity, no flags.
//   - Digests (section 3.4): exactly one, pbkdf2 with sha256 at the
//     iterations this software's format writes, binding every keyslot to the
//     one segment, with a 32-byte salt and digest.
//   - Config (section 3.5): json_size and keyslots_size as formatted, and no
//     flags and no requirements.
//   - Tokens (section 3.6): none, or the owners' recovery record alone,
//     naming the recovery slot, well formed.
func Check(region []byte) (*Header, error) {
	if len(region) != DataOffset {
		return nil, refuse("the header region is %d bytes, want %d", len(region), DataOffset)
	}
	primary, err := checkBinary(region[0:HeaderSize], 0)
	if err != nil {
		return nil, err
	}
	secondary, err := checkBinary(region[HeaderSize:2*HeaderSize], HeaderSize)
	if err != nil {
		return nil, err
	}
	if primary.seqid != secondary.seqid || primary.uuid != secondary.uuid ||
		!bytes.Equal(region[binaryHeaderSize:HeaderSize], region[HeaderSize+binaryHeaderSize:2*HeaderSize]) {
		return nil, refuse("the primary and secondary headers differ")
	}

	text, err := jsonText(region[binaryHeaderSize:HeaderSize])
	if err != nil {
		return nil, err
	}
	if err := checkJSONShape(text); err != nil {
		return nil, err
	}
	var m metadata
	if err := strictDecode(text, &m); err != nil {
		return nil, refuse("the header's metadata: %v", err)
	}
	if err := m.check(); err != nil {
		return nil, err
	}
	return &Header{Region: region, UUID: primary.uuid, meta: m}, nil
}

type binaryHeader struct {
	seqid uint64
	uuid  string
}

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// The binary header's fields (on-disk format figure 2), big-endian.
const (
	offMagic     = 0
	offVersion   = 6
	offHdrSize   = 8
	offSeqID     = 16
	offLabel     = 24
	offCsumAlg   = 72
	offSalt      = 104
	offUUID      = 168
	offSubsystem = 208
	offHdrOffset = 256
	offPadding   = 264
	offCsum      = 448
	offPad4096   = 512
)

var (
	magic1st = []byte("LUKS\xba\xbe")
	magic2nd = []byte("SKUL\xba\xbe")
)

func checkBinary(h []byte, at uint64) (binaryHeader, error) {
	which := "primary"
	want := magic1st
	if at != 0 {
		which, want = "secondary", magic2nd
	}
	if !bytes.Equal(h[offMagic:offVersion], want) {
		return binaryHeader{}, refuse("the %s header has no LUKS2 magic", which)
	}
	if v := binary.BigEndian.Uint16(h[offVersion:]); v != 2 {
		return binaryHeader{}, refuse("the %s header is version %d, want 2", which, v)
	}
	if s := binary.BigEndian.Uint64(h[offHdrSize:]); s != HeaderSize {
		return binaryHeader{}, refuse("the %s header size is %d, want %d", which, s, HeaderSize)
	}
	if o := binary.BigEndian.Uint64(h[offHdrOffset:]); o != at {
		return binaryHeader{}, refuse("the %s header says it is at %d, and it is at %d", which, o, at)
	}
	if !allZero(h[offLabel:offCsumAlg]) || !allZero(h[offSubsystem:offHdrOffset]) {
		return binaryHeader{}, refuse("the %s header carries a label or subsystem", which)
	}
	if !bytes.Equal(h[offCsumAlg:offCsumAlg+7], []byte("sha256\x00")) || !allZero(h[offCsumAlg+7:offSalt]) {
		return binaryHeader{}, refuse("the %s header's checksum is not sha256", which)
	}
	u := h[offUUID:offSubsystem]
	end := bytes.IndexByte(u, 0)
	if end < 0 || !allZero(u[end:]) || !uuidPattern.Match(u[:end]) {
		return binaryHeader{}, refuse("the %s header's UUID is not well formed", which)
	}
	if !allZero(h[offPadding:offCsum]) || !allZero(h[offCsum+sha256.Size:offPad4096]) || !allZero(h[offPad4096:binaryHeaderSize]) {
		return binaryHeader{}, refuse("the %s header has non-zero padding", which)
	}
	var zeroed [binaryHeaderSize]byte
	copy(zeroed[:], h[:binaryHeaderSize])
	clear(zeroed[offCsum : offCsum+64])
	d := sha256.New()
	d.Write(zeroed[:])
	d.Write(h[binaryHeaderSize:HeaderSize])
	if !bytes.Equal(d.Sum(nil), h[offCsum:offCsum+sha256.Size]) {
		return binaryHeader{}, refuse("the %s header's checksum does not match", which)
	}
	return binaryHeader{seqid: binary.BigEndian.Uint64(h[offSeqID:]), uuid: string(u[:end])}, nil
}

// jsonText is the JSON area's text: up to its terminating zero, with only
// zeros after it.
func jsonText(area []byte) ([]byte, error) {
	end := bytes.IndexByte(area, 0)
	if end <= 0 || !allZero(area[end:]) {
		return nil, refuse("the header's metadata is not one zero-terminated text")
	}
	return area[:end], nil
}

// maxDepth bounds JSON nesting: the deepest this software writes is an owner
// entry inside the recovery record (root, tokens, token, owners, entry).
const maxDepth = 5

// checkJSONShape walks the text once, refusing duplicate member names, nesting
// past maxDepth, and anything after the one top-level object.
func checkJSONShape(text []byte) error {
	dec := json.NewDecoder(bytes.NewReader(text))
	type frame struct {
		object bool
		names  map[string]bool
		key    bool // the next token in an object is a member name
	}
	var stack []frame
	first := true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return refuse("the header's metadata is not valid JSON: %v", err)
		}
		if first {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return refuse("the header's metadata is not a JSON object")
			}
			first = false
		} else if len(stack) == 0 {
			return refuse("the header's metadata has text after its object")
		}
		if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].key {
			name, ok := tok.(string)
			if !ok {
				if d, isDelim := tok.(json.Delim); isDelim && d == '}' {
					stack = stack[:n-1]
					if m := len(stack); m > 0 && stack[m-1].object {
						stack[m-1].key = true
					}
					continue
				}
				return refuse("the header's metadata has a member with no name")
			}
			if !memberName(name) {
				return refuse("the header's metadata has a member named %q, which this software does not write", name)
			}
			if stack[n-1].names[name] {
				return refuse("the header's metadata names %q twice", name)
			}
			stack[n-1].names[name] = true
			stack[n-1].key = false
			continue
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{', '[':
				if len(stack) >= maxDepth {
					return refuse("the header's metadata nests too deeply")
				}
				stack = append(stack, frame{object: d == '{', names: map[string]bool{}, key: d == '{'})
				continue
			case '}', ']':
				stack = stack[:len(stack)-1]
			}
		}
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].key = true
		}
	}
	if first {
		return refuse("the header's metadata is empty")
	}
	if len(stack) != 0 {
		return refuse("the header's metadata is not complete JSON")
	}
	return nil
}

// memberName reports whether name is spelt as this software and cryptsetup
// write member names: lowercase ASCII letters, digits and underscores, or a
// keyslot, segment, digest or token number in canonical decimal. Every name
// is held to this before the metadata is decoded, because Go's decoder
// matches names to fields without regard to case, and cryptsetup does not:
// with only these spellings allowed, the decoder's match is exact.
func memberName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	digits := true
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z' || c == '_':
			digits = false
		default:
			return false
		}
	}
	return !digits || name == "0" || name[0] != '0'
}

func strictDecode(text []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("text after the object")
	}
	return nil
}

// The JSON metadata, as this software writes it (on-disk format section 3).
// Decoded strictly: a member not listed here is a refusal.
type metadata struct {
	Keyslots map[string]keyslot         `json:"keyslots"`
	Tokens   map[string]json.RawMessage `json:"tokens"`
	Segments map[string]segment         `json:"segments"`
	Digests  map[string]digest          `json:"digests"`
	Config   config                     `json:"config"`
}

type keyslot struct {
	Type    string `json:"type"`
	KeySize int    `json:"key_size"`
	AF      struct {
		Type    string `json:"type"`
		Stripes int    `json:"stripes"`
		Hash    string `json:"hash"`
	} `json:"af"`
	Area struct {
		Type       string `json:"type"`
		Offset     string `json:"offset"`
		Size       string `json:"size"`
		Encryption string `json:"encryption"`
		KeySize    int    `json:"key_size"`
	} `json:"area"`
	KDF struct {
		Type   string `json:"type"`
		Time   int    `json:"time"`
		Memory int    `json:"memory"`
		CPUs   int    `json:"cpus"`
		Salt   string `json:"salt"`
	} `json:"kdf"`
}

type segment struct {
	Type       string `json:"type"`
	Offset     string `json:"offset"`
	Size       string `json:"size"`
	IVTweak    string `json:"iv_tweak"`
	Encryption string `json:"encryption"`
	SectorSize int    `json:"sector_size"`
}

type digest struct {
	Type       string   `json:"type"`
	Keyslots   []string `json:"keyslots"`
	Segments   []string `json:"segments"`
	Hash       string   `json:"hash"`
	Iterations int      `json:"iterations"`
	Salt       string   `json:"salt"`
	Digest     string   `json:"digest"`
}

type config struct {
	JSONSize     string `json:"json_size"`
	KeyslotsSize string `json:"keyslots_size"`
}

type recoveryToken struct {
	Type     string   `json:"type"`
	Keyslots []string `json:"keyslots"`
	Owners   []struct {
		EPK     string `json:"epk_b64"`
		Wrapped string `json:"wrapped_b64"`
		Nonce   string `json:"nonce_b64"`
		Owner   string `json:"owner_bytes_b64"`
	} `json:"owners"`
}

// areaSize is a keyslot area for a VolumeKeySize key split into afStripes,
// rounded up to 4096 bytes as cryptsetup allocates it.
const (
	afBytes  = VolumeKeySize * afStripes
	areaSize = (afBytes + 4095) / 4096 * 4096
)

func (m *metadata) check() error {
	if m.Keyslots == nil || m.Tokens == nil || m.Segments == nil || m.Digests == nil {
		return refuse("the header's metadata lacks a mandatory object")
	}

	// Config.
	if m.Config.JSONSize != strconv.Itoa(jsonAreaSize) || m.Config.KeyslotsSize != strconv.Itoa(KeyslotsSize) {
		return refuse("the header's areas are not the sizes this software formats")
	}

	// Segments.
	if len(m.Segments) != 1 {
		return refuse("the header has %d data segments, want 1", len(m.Segments))
	}
	s, ok := m.Segments["0"]
	if !ok || s.Type != "crypt" || s.Offset != strconv.Itoa(DataOffset) || s.Size != "dynamic" ||
		s.IVTweak != "0" || s.Encryption != Cipher || s.SectorSize != SectorSize {
		return refuse("the data segment is not the one this software formats")
	}

	// Keyslots.
	if _, ok := m.Keyslots[LaunchSlot]; !ok {
		return refuse("the header has no launch keyslot")
	}
	type span struct{ from, to uint64 }
	var spans []span
	for name, k := range m.Keyslots {
		if name != LaunchSlot && name != RecoverySlot {
			return refuse("the header carries keyslot %q, which this software does not create", name)
		}
		if k.Type != "luks2" || k.KeySize != VolumeKeySize {
			return refuse("keyslot %s is not a luks2 keyslot for a %d-byte key", name, VolumeKeySize)
		}
		if k.AF.Type != "luks1" || k.AF.Stripes != afStripes || k.AF.Hash != afHash {
			return refuse("keyslot %s's anti-forensic split is not luks1, %d stripes, %s", name, afStripes, afHash)
		}
		if k.Area.Type != "raw" || k.Area.Encryption != Cipher || k.Area.KeySize != VolumeKeySize {
			return refuse("keyslot %s's area is not encrypted with %s under a %d-byte key", name, Cipher, VolumeKeySize)
		}
		off, err1 := uint64String(k.Area.Offset)
		size, err2 := uint64String(k.Area.Size)
		if err1 != nil || err2 != nil || size != areaSize || off%4096 != 0 ||
			off < 2*HeaderSize || off > 2*HeaderSize+KeyslotsSize-areaSize {
			return refuse("keyslot %s's area is not inside the keyslot area", name)
		}
		spans = append(spans, span{off, off + size})
		if k.KDF.Type != "argon2id" {
			return refuse("keyslot %s's KDF is %q, want argon2id", name, k.KDF.Type)
		}
		if k.KDF.Time != KDFTime || k.KDF.Memory != KDFMemoryKiB || k.KDF.CPUs != KDFThreads {
			return refuse("keyslot %s's KDF costs are not the ones this software writes", name)
		}
		if b, err := base64.StdEncoding.Strict().DecodeString(k.KDF.Salt); err != nil || len(b) != saltSize {
			return refuse("keyslot %s's KDF salt is not %d bytes", name, saltSize)
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].from < spans[j].from })
	for i := 1; i < len(spans); i++ {
		if spans[i].from < spans[i-1].to {
			return refuse("two keyslot areas overlap")
		}
	}

	// Digests.
	if len(m.Digests) != 1 {
		return refuse("the header has %d key digests, want 1", len(m.Digests))
	}
	d, ok := m.Digests["0"]
	slots := make([]string, 0, len(m.Keyslots))
	for name := range m.Keyslots {
		slots = append(slots, name)
	}
	sort.Strings(slots)
	got := slices.Clone(d.Keyslots)
	sort.Strings(got)
	if !ok || d.Type != "pbkdf2" || d.Hash != "sha256" || !slices.Equal(got, slots) ||
		!slices.Equal(d.Segments, []string{"0"}) ||
		d.Iterations != digestIterations {
		return refuse("the key digest does not bind exactly this header's keyslots to its segment")
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(d.Salt); err != nil || len(b) != saltSize {
		return refuse("the key digest's salt is not %d bytes", saltSize)
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(d.Digest); err != nil || len(b) != sha256.Size {
		return refuse("the key digest is not %d bytes", sha256.Size)
	}

	// Tokens: the recovery record exactly when the recovery slot is present.
	_, recovery := m.Keyslots[RecoverySlot]
	switch {
	case len(m.Tokens) == 0 && !recovery:
	case len(m.Tokens) == 1 && recovery:
		raw, ok := m.Tokens["0"]
		if !ok {
			return refuse("the recovery record is not token 0")
		}
		if err := checkRecoveryToken(raw); err != nil {
			return err
		}
	default:
		return refuse("the header's tokens do not match its keyslots")
	}
	return nil
}

func checkRecoveryToken(raw []byte) error {
	var t recoveryToken
	if err := strictDecode(raw, &t); err != nil {
		return refuse("the recovery record: %v", err)
	}
	if t.Type != RecoveryTokenType || !slices.Equal(t.Keyslots, []string{RecoverySlot}) {
		return refuse("the token is not the owners' recovery record for keyslot %s", RecoverySlot)
	}
	if n := len(t.Owners); n == 0 || n%recoveryPadTo != 0 || n > recoveryOwnersMax {
		return refuse("the recovery record has %d entries", n)
	}
	for i, o := range t.Owners {
		for _, f := range []struct {
			s string
			n int
		}{{o.EPK, recoveryEPKLen}, {o.Wrapped, recoveryWrappedLen}, {o.Nonce, recoveryNonceLen}, {o.Owner, recoveryOwnerLen}} {
			if b, err := base64.StdEncoding.Strict().DecodeString(f.s); err != nil || len(b) != f.n {
				return refuse("recovery entry %d is not well formed", i)
			}
		}
	}
	return nil
}

// uint64String reads a string-uint64 (on-disk format section 3) in its one
// canonical decimal spelling.
func uint64String(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s {
		return 0, fmt.Errorf("not a canonical unsigned integer: %q", s)
	}
	return v, nil
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// UnusedKeyslotArea is the keyslot area, from the end of the secondary header
// to the data, less every area the header's keyslots occupy, as sorted ranges.
func (h *Header) UnusedKeyslotArea() [][2]uint64 {
	var used [][2]uint64
	for _, k := range h.meta.Keyslots {
		off, err1 := uint64String(k.Area.Offset)
		size, err2 := uint64String(k.Area.Size)
		if err1 == nil && err2 == nil {
			used = append(used, [2]uint64{off, off + size})
		}
	}
	sort.Slice(used, func(i, j int) bool { return used[i][0] < used[j][0] })
	var free [][2]uint64
	at := uint64(2 * HeaderSize)
	for _, u := range used {
		if u[0] > at {
			free = append(free, [2]uint64{at, u[0]})
		}
		at = max(at, u[1])
	}
	if at < DataOffset {
		free = append(free, [2]uint64{at, DataOffset})
	}
	return free
}
