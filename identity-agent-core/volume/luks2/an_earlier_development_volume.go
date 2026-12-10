//go:build devsealedvolume

package luks2

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
)

// A DEVELOPMENT VOLUME MADE BEFORE THIS RELEASE.
//
// Its header was formatted by cryptsetup with benchmarked costs, so Check
// refuses it. Package volume moves such a volume, once, to a header of the
// shape Check accepts, keeping its volume key and its data. What it needs from
// the earlier header is read here, from the metadata cryptsetup prints for it
// (luksDump --dump-json-metadata). Compiled only into a development build, and
// removed in the next release.

// EarlierLayout is what an earlier development volume's header says about
// where things are.
type EarlierLayout struct {
	meta metadata
	// Areas maps each keyslot to the bytes [from, to) of the header region it
	// occupies.
	Areas map[string][2]uint64
}

// earlierDigestIterationsMax bounds the key digest's PBKDF2 iterations, which
// cryptsetup benchmarked when it formatted the volume.
const earlierDigestIterationsMax = 1 << 24

// ReadEarlierLayout reads cryptsetup's metadata for an earlier development
// volume and refuses one whose data is not where, and not encrypted how, a
// header of this software's shape would put it: then a new header could not
// carry the same data.
func ReadEarlierLayout(metaJSON []byte) (*EarlierLayout, error) {
	// Keyslots, tokens and digests may carry members cryptsetup writes and
	// this software does not (a keyslot's priority); the data segment and the
	// configuration are decoded strictly, so an integrity profile, a flag or a
	// requirement on either is refused rather than dropped.
	var top struct {
		Keyslots map[string]json.RawMessage `json:"keyslots"`
		Tokens   map[string]json.RawMessage `json:"tokens"`
		Segments map[string]json.RawMessage `json:"segments"`
		Digests  map[string]json.RawMessage `json:"digests"`
		Config   json.RawMessage            `json:"config"`
	}
	if err := json.Unmarshal(metaJSON, &top); err != nil {
		return nil, fmt.Errorf("the earlier header's metadata: %w", err)
	}
	var m metadata
	m.Keyslots, m.Segments, m.Digests = map[string]keyslot{}, map[string]segment{}, map[string]digest{}
	m.Tokens = top.Tokens
	for name, raw := range top.Keyslots {
		var k keyslot
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("the earlier header's keyslot %s: %w", name, err)
		}
		m.Keyslots[name] = k
	}
	for name, raw := range top.Digests {
		var d digest
		if err := json.Unmarshal(raw, &d); err != nil {
			return nil, fmt.Errorf("the earlier header's digest %s: %w", name, err)
		}
		m.Digests[name] = d
	}
	for name, raw := range top.Segments {
		var sg segment
		if err := strictDecode(raw, &sg); err != nil {
			return nil, fmt.Errorf("the earlier header's data segment %s carries what this software's does not: %w", name, err)
		}
		m.Segments[name] = sg
	}
	if err := strictDecode(top.Config, &m.Config); err != nil {
		return nil, fmt.Errorf("the earlier header's configuration carries what this software's does not: %w", err)
	}
	if m.Config.JSONSize != fmt.Sprint(jsonAreaSize) || m.Config.KeyslotsSize != fmt.Sprint(KeyslotsSize) {
		return nil, fmt.Errorf("the earlier header's areas are not this software's sizes")
	}
	s, ok := m.Segments["0"]
	if len(m.Segments) != 1 || !ok || s.Type != "crypt" || s.Offset != fmt.Sprint(DataOffset) ||
		s.Size != "dynamic" || s.IVTweak != "0" || s.Encryption != Cipher || s.SectorSize != SectorSize {
		return nil, fmt.Errorf("the earlier volume's data is not where, or not encrypted how, this software's header puts it")
	}
	d, ok := m.Digests["0"]
	if len(m.Digests) != 1 || !ok || d.Type != "pbkdf2" || d.Hash != "sha256" ||
		d.Iterations < digestIterations || d.Iterations > earlierDigestIterationsMax ||
		!slices.Equal(d.Segments, []string{"0"}) {
		return nil, fmt.Errorf("the earlier header's key digest is not one this software can check")
	}
	l := &EarlierLayout{meta: m, Areas: map[string][2]uint64{}}
	for name, k := range m.Keyslots {
		off, err1 := uint64String(k.Area.Offset)
		size, err2 := uint64String(k.Area.Size)
		if err1 != nil || err2 != nil || off < 2*HeaderSize || off+size > DataOffset {
			return nil, fmt.Errorf("the earlier header's keyslot %s is not inside its keyslot area", name)
		}
		l.Areas[name] = [2]uint64{off, off + size}
	}
	return l, nil
}

// The bounds on an earlier keyslot's argon2id costs, which the earlier release
// benchmarked (time) or pinned (memory 32 MiB): they bound the work and the
// memory one attempt costs a small machine.
const (
	earlierKDFTimeMax    = 4096
	earlierKDFMemoryMax  = 65536
	earlierKDFThreadsMax = 4
)

// UnwrapEarlier recovers the volume key from keyslot slot of an earlier
// development volume, over its header region, as Unwrap does for a checked
// header. The keyslot has the shape Check accepts, at argon2id costs within
// the bounds above.
func (l *EarlierLayout) UnwrapEarlier(region []byte, slot string, passphrase []byte) ([]byte, error) {
	if len(region) != DataOffset {
		return nil, fmt.Errorf("the header region is %d bytes, want %d", len(region), DataOffset)
	}
	k, ok := l.meta.Keyslots[slot]
	if !ok {
		return nil, fmt.Errorf("the earlier header has no keyslot %s", slot)
	}
	a := l.Areas[slot]
	if k.Type != "luks2" || k.KeySize != VolumeKeySize || k.AF.Type != "luks1" || k.AF.Stripes != afStripes ||
		k.AF.Hash != afHash || k.Area.Type != "raw" || k.Area.Encryption != Cipher ||
		k.Area.KeySize != VolumeKeySize || a[1]-a[0] != areaSize || k.KDF.Type != "argon2id" ||
		k.KDF.Time < 1 || k.KDF.Time > earlierKDFTimeMax || k.KDF.Memory < 8 ||
		k.KDF.Memory > earlierKDFMemoryMax || k.KDF.CPUs < 1 || k.KDF.CPUs > earlierKDFThreadsMax {
		return nil, fmt.Errorf("the earlier header's keyslot %s is not one this software or its earlier release adds", slot)
	}
	if b, err := base64.StdEncoding.Strict().DecodeString(k.KDF.Salt); err != nil || len(b) != saltSize {
		return nil, fmt.Errorf("the earlier header's keyslot %s's salt is not %d bytes", slot, saltSize)
	}
	if !slices.Contains(l.meta.Digests["0"].Keyslots, slot) {
		return nil, fmt.Errorf("the earlier header's digest does not cover keyslot %s", slot)
	}
	return Unwrap(&Header{Region: region, meta: l.meta}, slot, passphrase)
}

// FormatWithVolumeKeyArgs are FormatArgs for a new header that keeps an
// existing volume key, read from volumeKeyFile, with the launch key read from
// keyFile, and the earlier header's UUID.
func FormatWithVolumeKeyArgs(device, volumeKeyFile, keyFile, uuid string) []string {
	args := FormatArgs(device)
	i := slices.Index(args, "-")
	args[i] = keyFile
	return append(args[:len(args)-1], "--volume-key-file", volumeKeyFile, "--uuid", uuid, device)
}

// AreaSize is the size of one keyslot's area in a header of this software's
// shape.
const AreaSize = areaSize

// SlotArgs are the keyslot costs every keyslot this software writes has.
func SlotArgs() []string { return slotArgs() }

// DevelopmentLabel is the label a development host writes on an earlier
// development volume before it moves the machine to a newer image. Only a
// volume that carries it is moved: nothing else on an earlier volume says it
// was a development machine's, and a production volume moved by mistake would
// no longer open for the production image it was made by.
const DevelopmentLabel = "development"

// CarriesDevelopmentLabel reports whether either binary header copy of region
// carries DevelopmentLabel as its label (on-disk format table 1).
func CarriesDevelopmentLabel(region []byte) bool {
	for _, at := range []int{0, HeaderSize} {
		label := region[at+offLabel : at+offCsumAlg]
		want := append([]byte(DevelopmentLabel), make([]byte, len(label)-len(DevelopmentLabel))...)
		if string(label) == string(want) {
			return true
		}
	}
	return false
}

// HeaderUUID is the UUID the primary binary header names.
func HeaderUUID(region []byte) string {
	u := region[offUUID:offSubsystem]
	if end := indexZero(u); end >= 0 {
		return string(u[:end])
	}
	return string(u)
}

func indexZero(b []byte) int {
	for i, x := range b {
		if x == 0 {
			return i
		}
	}
	return -1
}
