package luks2_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	. "identity-agent-core/volume/luks2"
	"identity-agent-core/volume/luks2/luks2test"
)

type builtHeader = luks2test.Header

var (
	b64    = luks2test.B64
	random = func(t *testing.T, n int) []byte { return luks2test.Random(t, n) }
)

const (
	testUUID         = luks2test.UUID
	binaryHeaderSize = luks2test.BinaryHeaderSize
	jsonAreaSize     = luks2test.JSONAreaSize
	offVersion       = luks2test.OffVersion
	offHdrSize       = luks2test.OffHdrSize
	offSeqID         = luks2test.OffSeqID
	offLabel         = luks2test.OffLabel
	offCsumAlg       = luks2test.OffCsumAlg
	offSalt          = luks2test.OffSalt
	offHdrOffset     = luks2test.OffHdrOffset
	offCsum          = luks2test.OffCsum
	offPad4096       = luks2test.OffPad4096
)

func newHeader(t *testing.T, passphrase []byte) *builtHeader { return luks2test.New(t, passphrase) }
func resum(hdr []byte)                                       { luks2test.Resum(hdr) }

var launchPassphrase = []byte("the key this launch derives, 32 by")

func TestAHeaderAsThisSoftwareFormatsItIsAccepted(t *testing.T) {
	b := newHeader(t, launchPassphrase)
	h, err := Check(b.Region)
	if err != nil {
		t.Fatal(err)
	}
	if h.UUID != testUUID || h.HasRecovery() {
		t.Fatalf("read UUID %q, recovery %v", h.UUID, h.HasRecovery())
	}
	key, err := Unwrap(h, LaunchSlot, launchPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, b.VolumeKey) {
		t.Fatal("the launch slot did not give the volume key")
	}
	if _, err := Unwrap(h, LaunchSlot, []byte("another launch's key")); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("another key: %v", err)
	}
}

func TestAHeaderWithTheOwnersRecoverySlotIsAccepted(t *testing.T) {
	b := newHeader(t, launchPassphrase)
	secret := []byte("the owners' recovery secret, 32 b")
	b.AddRecovery(t, secret)
	h, err := Check(b.Region)
	if err != nil {
		t.Fatal(err)
	}
	if !h.HasRecovery() {
		t.Fatal("the recovery slot was not seen")
	}
	for _, c := range []struct {
		slot string
		key  []byte
	}{{LaunchSlot, launchPassphrase}, {RecoverySlot, secret}} {
		got, err := Unwrap(h, c.slot, c.key)
		if err != nil || !bytes.Equal(got, b.VolumeKey) {
			t.Fatalf("slot %s: %v", c.slot, err)
		}
	}
}

// One mutation per rule. Each is applied to a header this software would
// format, and each must be refused as not this software's volume.
func TestEveryHeaderThisSoftwareDoesNotFormatIsRefused(t *testing.T) {
	slot0 := func(b *builtHeader) map[string]any { return b.Obj("keyslots", LaunchSlot) }
	for _, c := range []struct {
		name   string
		mutate func(t *testing.T, b *builtHeader)
	}{
		// Keyslots.
		{"keyslot area with cipher_null", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["encryption"] = "cipher_null-ecb"
		}},
		{"keyslot area with a plain cipher", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["encryption"] = "plain"
		}},
		{"keyslot area with another cipher", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["encryption"] = "aes-cbc-essiv:sha256"
		}},
		{"keyslot area key of 32 bytes", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["key_size"] = 32
		}},
		{"pbkdf2 with 1 iteration", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"] = map[string]any{"type": "pbkdf2", "hash": "sha256", "iterations": 1, "salt": b64(random(t, 32))}
		}},
		{"argon2i", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["type"] = "argon2i"
		}},
		{"argon2id below the memory floor", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["memory"] = 1024
		}},
		{"argon2id below the time floor", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["time"] = 1
		}},
		{"argon2id time above this software's", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["time"] = 5
		}},
		{"argon2id memory above this software's", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["memory"] = 65536
		}},
		{"argon2id with two threads", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["cpus"] = 2
		}},
		{"argon2id above the memory bound", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["memory"] = 4 << 20
		}},
		{"short KDF salt", func(t *testing.T, b *builtHeader) {
			slot0(b)["kdf"].(map[string]any)["salt"] = b64(random(t, 16))
		}},
		{"keyslot key of 32 bytes", func(t *testing.T, b *builtHeader) { slot0(b)["key_size"] = 32 }},
		{"anti-forensic stripes 1", func(t *testing.T, b *builtHeader) {
			slot0(b)["af"].(map[string]any)["stripes"] = 1
		}},
		{"extra keyslot", func(t *testing.T, b *builtHeader) {
			b.Obj("keyslots")["2"] = slot0(b)
			d := b.Obj("digests", "0")
			d["keyslots"] = append(d["keyslots"].([]any), "2")
		}},
		{"no launch keyslot", func(t *testing.T, b *builtHeader) {
			b.Obj("keyslots")["1"] = slot0(b)
			delete(b.Obj("keyslots"), "0")
			b.Obj("digests", "0")["keyslots"] = []any{"1"}
		}},
		{"recovery keyslot without its record", func(t *testing.T, b *builtHeader) {
			k := map[string]any{}
			for n, v := range slot0(b) {
				k[n] = v
			}
			k["area"] = map[string]any{"type": "raw", "offset": "290816", "size": "258048", "encryption": Cipher, "key_size": 64}
			b.Obj("keyslots")["1"] = k
			d := b.Obj("digests", "0")
			d["keyslots"] = append(d["keyslots"].([]any), "1")
		}},
		{"keyslot area outside the keyslot area", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["offset"] = "16777216"
		}},
		{"keyslot area inside the headers", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["offset"] = "4096"
		}},
		{"keyslot area of another size", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["size"] = "4096"
		}},
		{"non-canonical number", func(t *testing.T, b *builtHeader) {
			slot0(b)["area"].(map[string]any)["offset"] = "032768"
		}},
		{"unknown keyslot member", func(t *testing.T, b *builtHeader) { slot0(b)["priority"] = 2 }},
		{"reencrypt keyslot", func(t *testing.T, b *builtHeader) { slot0(b)["type"] = "reencrypt" }},

		// Segments.
		{"extra segment", func(t *testing.T, b *builtHeader) {
			b.Obj("segments")["1"] = b.Obj("segments", "0")
		}},
		{"linear segment", func(t *testing.T, b *builtHeader) { b.Obj("segments", "0")["type"] = "linear" }},
		{"segment at another offset", func(t *testing.T, b *builtHeader) { b.Obj("segments", "0")["offset"] = "0" }},
		{"segment with another cipher", func(t *testing.T, b *builtHeader) {
			b.Obj("segments", "0")["encryption"] = "cipher_null-ecb"
		}},
		{"segment with 4096-byte sectors", func(t *testing.T, b *builtHeader) { b.Obj("segments", "0")["sector_size"] = 4096 }},
		{"segment with integrity", func(t *testing.T, b *builtHeader) {
			b.Obj("segments", "0")["integrity"] = map[string]any{"type": "hmac(sha256)", "journal_encryption": "none", "journal_integrity": "none"}
		}},
		{"segment with flags", func(t *testing.T, b *builtHeader) {
			b.Obj("segments", "0")["flags"] = []any{"in-reencryption"}
		}},
		{"fixed segment size", func(t *testing.T, b *builtHeader) { b.Obj("segments", "0")["size"] = "1048576" }},
		{"IV tweak not zero", func(t *testing.T, b *builtHeader) { b.Obj("segments", "0")["iv_tweak"] = "1" }},

		// Digests.
		{"digest not binding the launch slot", func(t *testing.T, b *builtHeader) {
			b.Obj("digests", "0")["keyslots"] = []any{}
		}},
		{"digest binding another segment", func(t *testing.T, b *builtHeader) {
			b.Obj("digests", "0")["segments"] = []any{"1"}
		}},
		{"second digest", func(t *testing.T, b *builtHeader) { b.Obj("digests")["1"] = b.Obj("digests", "0") }},
		{"digest with sha1", func(t *testing.T, b *builtHeader) { b.Obj("digests", "0")["hash"] = "sha1" }},
		{"digest with 1 iteration", func(t *testing.T, b *builtHeader) { b.Obj("digests", "0")["iterations"] = 1 }},
		{"digest with more iterations than this software writes", func(t *testing.T, b *builtHeader) {
			b.Obj("digests", "0")["iterations"] = 1001
		}},

		// Config.
		{"requirements set", func(t *testing.T, b *builtHeader) {
			b.Obj("config")["requirements"] = []any{"online-reencrypt-v2"}
		}},
		{"flags set", func(t *testing.T, b *builtHeader) { b.Obj("config")["flags"] = []any{"allow-discards"} }},
		{"another keyslot area size", func(t *testing.T, b *builtHeader) { b.Obj("config")["keyslots_size"] = "4161536" }},
		{"unknown top-level object", func(t *testing.T, b *builtHeader) { b.Meta["extra"] = map[string]any{} }},

		// Tokens.
		{"unknown token type", func(t *testing.T, b *builtHeader) {
			b.Meta["tokens"] = map[string]any{"0": map[string]any{"type": "luks2-keyring", "keyslots": []any{"0"}, "key_description": "x"}}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newHeader(t, launchPassphrase)
			c.mutate(t, b)
			b.Write(t)
			refused(t, b.Region)
		})
	}
}

// Rules on the record itself, with the recovery slot present.
func TestAMalformedRecoveryRecordIsRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		mutate func(tok map[string]any)
	}{
		{"another type", func(tok map[string]any) { tok["type"] = "identity-agent-owner-recovery-v1" }},
		{"naming the launch slot", func(tok map[string]any) { tok["keyslots"] = []any{"0"} }},
		{"seven entries", func(tok map[string]any) { tok["owners"] = tok["owners"].([]any)[:7] }},
		{"a short entry", func(tok map[string]any) {
			tok["owners"].([]any)[3].(map[string]any)["nonce_b64"] = b64([]byte("short"))
		}},
		{"an entry without owner bytes", func(tok map[string]any) {
			delete(tok["owners"].([]any)[5].(map[string]any), "owner_bytes_b64")
		}},
		{"an extra member", func(tok map[string]any) { tok["note"] = "x" }},
		{"overlapping keyslot areas", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newHeader(t, launchPassphrase)
			b.AddRecovery(t, []byte("the owners' recovery secret, 32 b"))
			if c.mutate == nil {
				b.Obj("keyslots", RecoverySlot)["area"].(map[string]any)["offset"] = "36864"
			} else {
				c.mutate(b.Obj("tokens", "0"))
			}
			b.Write(t)
			refused(t, b.Region)
		})
	}
}

// Rules on the binary headers and the JSON text, mutated in the bytes.
func TestAHeaderWhoseBytesAreNotThisSoftwaresIsRefused(t *testing.T) {
	text := func(t *testing.T, b *builtHeader) []byte { return b.Text(t) }
	for _, c := range []struct {
		name   string
		mutate func(t *testing.T, b *builtHeader)
	}{
		{"inconsistent secondary header", func(t *testing.T, b *builtHeader) {
			other := bytes.Replace(text(t, b), []byte(`"iterations":1000`), []byte(`"iterations":1001`), 1)
			b.WriteText(t, text(t, b), other)
		}},
		{"secondary header with another seqid", func(t *testing.T, b *builtHeader) {
			binary.BigEndian.PutUint64(b.Region[HeaderSize+offSeqID:], 9)
			resum(b.Region[HeaderSize : 2*HeaderSize])
		}},
		{"wrong checksum", func(t *testing.T, b *builtHeader) { b.Region[offCsum] ^= 1 }},
		{"version 1", func(t *testing.T, b *builtHeader) {
			binary.BigEndian.PutUint16(b.Region[offVersion:], 1)
			resum(b.Region[:HeaderSize])
		}},
		{"header size of 32 KiB", func(t *testing.T, b *builtHeader) {
			binary.BigEndian.PutUint64(b.Region[offHdrSize:], 0x8000)
			resum(b.Region[:HeaderSize])
		}},
		{"misplaced secondary", func(t *testing.T, b *builtHeader) {
			binary.BigEndian.PutUint64(b.Region[HeaderSize+offHdrOffset:], 0)
			resum(b.Region[HeaderSize : 2*HeaderSize])
		}},
		{"label set", func(t *testing.T, b *builtHeader) {
			copy(b.Region[offLabel:], "data")
			resum(b.Region[:HeaderSize])
		}},
		{"padding set", func(t *testing.T, b *builtHeader) {
			b.Region[offPad4096+100] = 1
			resum(b.Region[:HeaderSize])
		}},
		{"checksum algorithm sha1", func(t *testing.T, b *builtHeader) {
			clear(b.Region[offCsumAlg:offSalt])
			copy(b.Region[offCsumAlg:], "sha1")
			resum(b.Region[:HeaderSize])
		}},
		{"duplicate member name", func(t *testing.T, b *builtHeader) {
			dup := bytes.Replace(text(t, b), []byte(`"tokens":{}`), []byte(`"tokens":{},"tokens":{}`), 1)
			b.WriteText(t, dup, dup)
		}},
		{"duplicate member name deeper", func(t *testing.T, b *builtHeader) {
			dup := bytes.Replace(text(t, b), []byte(`"iterations":1000`), []byte(`"iterations":1000,"iterations":1000`), 1)
			b.WriteText(t, dup, dup)
		}},
		{"oversized metadata with no terminator", func(t *testing.T, b *builtHeader) {
			big := append(text(t, b), bytes.Repeat([]byte(" "), jsonAreaSize)...)[:jsonAreaSize]
			b.WriteText(t, big, big)
		}},
		{"deep nesting", func(t *testing.T, b *builtHeader) {
			deep := bytes.Replace(text(t, b), []byte(`"tokens":{}`), []byte(`"tokens":{"0":{"a":{"b":{"c":{}}}}}`), 1)
			b.WriteText(t, deep, deep)
		}},
		{"text after the object", func(t *testing.T, b *builtHeader) {
			more := append(text(t, b), []byte(` {}`)...)
			b.WriteText(t, more, more)
		}},
		{"bytes after the terminator", func(t *testing.T, b *builtHeader) {
			b.Region[binaryHeaderSize+len(text(t, b))+5] = 'x'
			resum(b.Region[:HeaderSize])
		}},
		{"UUID differing between the copies", func(t *testing.T, b *builtHeader) {
			copy(b.Region[HeaderSize+luks2test.OffUUID:], "5e3adb77")
			resum(b.Region[HeaderSize : 2*HeaderSize])
		}},
		{"bytes after the terminator in both copies", func(t *testing.T, b *builtHeader) {
			for _, at := range []int{0, HeaderSize} {
				b.Region[at+binaryHeaderSize+len(text(t, b))+5] = 'x'
				resum(b.Region[at : at+HeaderSize])
			}
		}},
		{"a float where an integer is", func(t *testing.T, b *builtHeader) {
			f := bytes.Replace(text(t, b), []byte(`"sector_size":512`), []byte(`"sector_size":512.0`), 1)
			b.WriteText(t, f, f)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newHeader(t, launchPassphrase)
			c.mutate(t, b)
			refused(t, b.Region)
		})
	}
}

// A digest that does not match the key the slot holds passes the shape check
// and opens nothing.
func TestADigestThatDoesNotMatchOpensNothing(t *testing.T) {
	b := newHeader(t, launchPassphrase)
	b.Obj("digests", "0")["digest"] = b64(random(t, 32))
	b.Write(t)
	h, err := Check(b.Region)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unwrap(h, LaunchSlot, launchPassphrase); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("a slot whose key does not match the digest opened: %v", err)
	}
}

func TestARegionOfAnotherLengthOrDeviceIsRefused(t *testing.T) {
	b := newHeader(t, launchPassphrase)
	refused(t, b.Region[:DataOffset-1])
	if _, err := Read(bytes.NewReader(b.Region), DataOffset); !errors.Is(err, ErrNotOurs) {
		t.Fatalf("a device too small for a data segment: %v", err)
	}
}

func refused(t *testing.T, region []byte) {
	t.Helper()
	h, err := Check(region)
	if err == nil {
		t.Fatalf("accepted (slots %v)", h.Slots())
	}
	if !errors.Is(err, ErrNotOurs) {
		t.Fatalf("refused without saying the volume is not this software's: %v", err)
	}
	t.Log(err)
	if !strings.Contains(err.Error(), "not carry a volume this software made") {
		t.Fatalf("the refusal does not say what it is: %v", err)
	}
}

// Member names are held to the exact spelling this software and cryptsetup
// write, so the header checked is the header cryptsetup reads: no case
// variant, no Unicode letter that folds to an ASCII one, no name the decoder
// would match to a field that cryptsetup would not.
func TestAMemberNameNotSpeltAsThisSoftwareWritesItIsRefused(t *testing.T) {
	for _, c := range []struct{ name, old, new string }{
		{"a case variant beside the exact name", `"encryption":"aes-xts-plain64","iv_tweak"`,
			`"encryption":"cipher_null-ecb","ENCRYPTION":"aes-xts-plain64","iv_tweak"`},
		{"a case variant in place of a top-level object", `"segments":`, `"SEGMENTS":`},
		{"a capitalised duplicate of a top-level object", `"keyslots":{"0"`, `"Keyslots":{},"keyslots":{"0"`},
		{"a mixed-case member in config", `"config":{`, `"config":{"Json_Size":"12288",`},
		{"the Kelvin sign for k", `"keyslots":{"0"`, `"\u212aeyslots":{},"keyslots":{"0"`},
		{"the long s for s", `"segments":`, `"\u017fegments":{},"segments":`},
		{"invalid UTF-8 in a name", `"segments":`, "\"segments\xff\":{},\"segments\":"},
		{"a slot number with a leading zero", `"keyslots":{"0"`, `"keyslots":{"00"`},
		{"an exponent where an integer is", `"sector_size":512`, `"sector_size":5.12e2`},
		{"a string where an integer is", `"stripes":4000`, `"stripes":"4000"`},
		{"null tokens", `"tokens":{}`, `"tokens":null`},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := newHeader(t, launchPassphrase)
			text := string(b.Text(t))
			if !strings.Contains(text, c.old) {
				t.Fatalf("the metadata has no %q", c.old)
			}
			text = strings.Replace(text, c.old, c.new, 1)
			b.WriteText(t, []byte(text), []byte(text))
			refused(t, b.Region)
		})
	}
}
