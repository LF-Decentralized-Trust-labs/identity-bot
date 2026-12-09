package avatar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"math/rand"
	"runtime"
	"strings"
	"testing"
)

// noise is a picture of w by h pixels of noise, the heaviest a picture of
// that size can be, as a PNG with transparency or a JPEG at the given quality.
func noise(t testing.TB, w, h int, format string, quality int) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	rand.New(rand.NewSource(int64(w*1000 + h))).Read(img.Pix)
	var buf bytes.Buffer
	var err error
	if format == "jpeg" {
		err = jpeg.Encode(&buf, img, &jpeg.Options{Quality: quality})
	} else {
		err = png.Encode(&buf, img)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// withPNGSize is a PNG whose header says w by h, whatever it holds.
func withPNGSize(raw []byte, w, h int) []byte {
	out := append([]byte(nil), raw...)
	binary.BigEndian.PutUint32(out[16:], uint32(w))
	binary.BigEndian.PutUint32(out[20:], uint32(h))
	binary.BigEndian.PutUint32(out[29:], crc32.ChecksumIEEE(out[12:29]))
	return out
}

// withJPEGSize is a JPEG whose header says w by h, whatever it holds.
func withJPEGSize(t testing.TB, raw []byte, w, h int) []byte {
	t.Helper()
	out := append([]byte(nil), raw...)
	for i := 2; i+9 < len(out); {
		if out[i] != 0xff {
			t.Fatal("not at a marker")
		}
		if out[i+1] == 0xc0 || out[i+1] == 0xc2 {
			binary.BigEndian.PutUint16(out[i+5:], uint16(h))
			binary.BigEndian.PutUint16(out[i+7:], uint16(w))
			return out
		}
		i += 2 + int(binary.BigEndian.Uint16(out[i+2:]))
	}
	t.Fatal("no frame header")
	return nil
}

// allocated is every byte fn allocated.
func allocated(fn func()) int64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return int64(after.TotalAlloc - before.TotalAlloc)
}

// The heaviest picture of Size by Size pixels is inside MaxSourceBytes in
// each format, so no picture of the size the rule asks for is refused for
// its bytes.
func TestAPictureOfTheLargestSizeIsInsideTheByteBound(t *testing.T) {
	for name, raw := range map[string][]byte{
		"a PNG of noise with transparency":       noise(t, Size, Size, "png", 0),
		"a JPEG of noise at the highest quality": noise(t, Size, Size, "jpeg", 100),
		"a JPEG of noise at quality 82":          noise(t, Size, Size, "jpeg", jpegQuality),
	} {
		if len(raw) > MaxSourceBytes*3/4 {
			t.Errorf("%s is %d bytes, close to or over the %d a picture may have", name, len(raw), MaxSourceBytes)
		}
		if err := Check(raw); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
		if _, err := Normalize(raw); err != nil {
			t.Errorf("%s was not opened: %v", name, err)
		}
	}
}

// pngChunk is one chunk of a PNG: its length, type, data and checksum.
func pngChunk(kind string, data []byte) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(data)))
	out = append(append(out, kind...), data...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out[4:]))
}

// withPNGChunks is a PNG with extra chunks put in after its header chunk.
func withPNGChunks(raw []byte, extra ...[]byte) []byte {
	const afterHeader = 8 + 25
	out := append([]byte(nil), raw[:afterHeader]...)
	for _, c := range extra {
		out = append(out, c...)
	}
	return append(out, raw[afterHeader:]...)
}

// withJPEGSegment is a JPEG with a segment put in after its start marker.
func withJPEGSegment(raw []byte, marker byte, data []byte) []byte {
	out := append([]byte{0xff, 0xd8, 0xff, marker}, binary.BigEndian.AppendUint16(nil, uint16(len(data)+2))...)
	return append(append(out, data...), raw[2:]...)
}

func repeated(c []byte, n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = c
	}
	return out
}

// Only the picture's pixels are kept: what a file carries beside them (text,
// where a photograph was taken, bytes after its end) is not in what Normalize
// returns, whether or not the picture had to be scaled, and the pixels of a
// picture already Size by Size are the ones that were sent.
func TestOnlyThePixelsOfAPictureAreKept(t *testing.T) {
	const beside = "beside-the-pixels"
	for _, side := range []int{Size, Size - 1} {
		plainPNG, plainJPEG := noise(t, side, Size, "png", 0), noise(t, side, Size, "jpeg", jpegQuality)
		for name, c := range map[string]struct{ plain, carrying []byte }{
			"a PNG with a text chunk":             {plainPNG, withPNGChunks(plainPNG, pngChunk("tEXt", []byte("Comment\x00"+beside)))},
			"a PNG with bytes after its end":      {plainPNG, append(append([]byte(nil), plainPNG...), beside...)},
			"a JPEG with a segment of its camera": {plainJPEG, withJPEGSegment(plainJPEG, 0xe1, []byte("Exif\x00\x00"+beside))},
			"a JPEG with bytes after its end":     {plainJPEG, append(append([]byte(nil), plainJPEG...), beside...)},
		} {
			if !bytes.Contains(c.carrying, []byte(beside)) {
				t.Fatalf("%s: the fixture carries nothing", name)
			}
			got, err := Normalize(c.carrying)
			if err != nil {
				t.Fatalf("%s, %d wide: %v", name, side, err)
			}
			kept, err := DecodeDataURI(got)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(kept, []byte(beside)) {
				t.Errorf("%s, %d wide: what was beside the pixels was kept", name, side)
			}
			if want, _ := Normalize(c.plain); got != want {
				t.Errorf("%s, %d wide: not the picture its pixels alone make", name, side)
			}
		}
	}
	// A PNG of Size by Size comes back with the pixels it went in with.
	raw := noise(t, Size, Size, "png", 0)
	got, err := Normalize(raw)
	if err != nil {
		t.Fatal(err)
	}
	kept, _ := DecodeDataURI(got)
	before, _ := png.Decode(bytes.NewReader(raw))
	after, err := png.Decode(bytes.NewReader(kept))
	if err != nil {
		t.Fatal(err)
	}
	for y := 0; y < Size; y++ {
		for x := 0; x < Size; x++ {
			r0, g0, b0, a0 := before.At(x, y).RGBA()
			r1, g1, b1, a1 := after.At(x, y).RGBA()
			if a0>>8 != a1>>8 || (a0 == 0xffff && (r0>>8 != r1>>8 || g0>>8 != g1>>8 || b0>>8 != b1>>8)) {
				t.Fatalf("pixel %d,%d changed", x, y)
			}
		}
	}
	// And a PNG written again is the same again, so nothing drifts.
	if again, _ := Normalize(kept); again != got {
		t.Error("a PNG this package wrote changes when it is written again")
	}
}

// A PNG is made of at most MaxPNGChunks chunks, counted before any of it is
// decoded: one chunk more is refused in words, and refusing a PNG of
// thousands allocates next to nothing. Chunks after the end chunk are not
// part of the picture and are not counted.
func TestAPNGOfTooManyChunksIsRefusedBeforeItIsDecoded(t *testing.T) {
	raw := noise(t, Size, Size, "png", 0)
	own := pngChunks(raw)
	empty := pngChunk("tEXt", nil)
	most := withPNGChunks(raw, repeated(empty, MaxPNGChunks-own)...)
	if err := Check(most); err != nil {
		t.Errorf("a PNG of %d chunks was refused: %v", MaxPNGChunks, err)
	}
	if took := allocated(func() { _, _ = Normalize(most) }); took > 2<<20 {
		t.Errorf("opening a PNG of %d chunks allocated %d bytes", MaxPNGChunks, took)
	}
	for name, tooMany := range map[string][]byte{
		"one chunk more":            withPNGChunks(raw, repeated(empty, MaxPNGChunks-own+1)...),
		"thousands before pixels":   withPNGChunks(raw, repeated(empty, 1900)...),
		"thousands of pixel pieces": withPNGChunks(raw, repeated(pngChunk("IDAT", nil), 1900)...),
	} {
		var err error
		took := allocated(func() { _, err = Normalize(tooMany) })
		if !errors.Is(err, ErrUnreadable) || err.Error() != ErrUnreadable.Error() {
			t.Errorf("%s: got %v", name, err)
		}
		if took > 64<<10 {
			t.Errorf("%s: refusing it allocated %d bytes", name, took)
		}
	}
	after := append(append([]byte(nil), raw...), bytes.Repeat(empty, 1000)...)
	if err := Check(after); err != nil {
		t.Errorf("chunks after the end were counted: %v", err)
	}
}

// Base64 broken into lines is the same picture: its spaces and line ends are
// not counted towards its length, so a picture of the most bytes there may be
// is taken however it is wrapped.
func TestBase64BrokenIntoLinesIsTheSamePicture(t *testing.T) {
	good := noise(t, Size, Size, "png", 0)
	// Bytes after a PNG's end are not read, so this is a picture of exactly
	// MaxSourceBytes.
	largest := append(append([]byte(nil), good...), make([]byte, MaxSourceBytes-len(good))...)
	encoded := DataURI("image/png", largest)
	head, body := encoded[:strings.Index(encoded, ",")+1], encoded[strings.Index(encoded, ",")+1:]
	var wrapped strings.Builder
	wrapped.WriteString(head)
	for len(body) > 76 {
		wrapped.WriteString(body[:76] + "\r\n")
		body = body[76:]
	}
	wrapped.WriteString(body + "\n")
	raw, err := DecodeDataURI(wrapped.String())
	if err != nil || !bytes.Equal(raw, largest) {
		t.Fatalf("a wrapped picture of %d bytes: %v", len(largest), err)
	}
	if err := CheckDataURI(wrapped.String()); err != nil {
		t.Errorf("refused: %v", err)
	}
	if _, err := DecodeDataURI(wrapped.String() + "AAAA"); !errors.Is(err, ErrTooManyBytes) {
		t.Errorf("three bytes more, wrapped: got %v", err)
	}
}

// What this package makes is itself a picture by the rule: a generated one,
// a normalized one and a drawn one all pass Check.
func TestEveryPictureThisPackageMakesIsAPicture(t *testing.T) {
	generated, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	normalized, err := Normalize(noise(t, 60, 90, "png", 0))
	if err != nil {
		t.Fatal(err)
	}
	drawn, err := Stylize(noise(t, Size, Size, "png", 0))
	if err != nil {
		t.Fatal(err)
	}
	for name, uri := range map[string]string{"generated": generated, "normalized": normalized, "drawn": drawn} {
		if err := CheckDataURI(uri); err != nil {
			t.Errorf("a %s picture is refused: %v", name, err)
		}
	}
}

// A picture over Size a side is refused from its header, in words that give
// its size and what to do, by every way in, and refusing it allocates next to
// nothing whatever size its header says.
func TestAPictureOverTheSizeIsRefusedFromItsHeader(t *testing.T) {
	small := noise(t, 8, 8, "png", 0)
	smallJPEG := noise(t, 8, 8, "jpeg", 82)
	for name, c := range map[string]struct {
		raw  []byte
		says string
	}{
		"a PNG one pixel too wide":      {noise(t, Size+1, Size, "png", 0), "101 by 100 pixels"},
		"a PNG one pixel too high":      {noise(t, Size, Size+1, "png", 0), "100 by 101 pixels"},
		"a JPEG one pixel too wide":     {noise(t, Size+1, Size, "jpeg", 82), "101 by 100 pixels"},
		"a PNG that says 30000 a side":  {withPNGSize(small, 30000, 30000), "30000 by 30000 pixels"},
		"a JPEG that says 60000 a side": {withJPEGSize(t, smallJPEG, 60000, 60000), "60000 by 60000 pixels"},
	} {
		t.Run(name, func(t *testing.T) {
			for way, in := range map[string]func([]byte) error{
				"Check":        Check,
				"CheckDataURI": func(raw []byte) error { return CheckDataURI(DataURI("image/png", raw)) },
				"Normalize":    func(raw []byte) error { _, err := Normalize(raw); return err },
				"Stylize":      func(raw []byte) error { _, err := Stylize(raw); return err },
			} {
				var err error
				took := allocated(func() { err = in(c.raw) })
				if err == nil || !strings.Contains(err.Error(), c.says) || !strings.Contains(err.Error(), "at most 100 by 100") {
					t.Errorf("%s: got %v, want its size and the most a picture may be", way, err)
				}
				if most := int64(4*len(c.raw) + 64<<10); took > most {
					t.Errorf("%s allocated %d bytes refusing it, more than %d", way, took, most)
				}
			}
		})
	}
}

// Every refusal is one sentence that says what to send: a picture over the
// byte bound (decided before its base64 is decoded), one in another format,
// and a JPEG or PNG that cannot be read, which carries none of the decoder's
// words.
func TestEveryRefusalOfAPictureSaysWhatToSend(t *testing.T) {
	good := noise(t, Size, Size, "png", 0)
	for name, c := range map[string]struct {
		uri  string
		want error
	}{
		"one byte over the byte bound": {DataURI("image/png", append(append([]byte(nil), good...), make([]byte, MaxSourceBytes+1-len(good))...)), ErrTooManyBytes},
		"megabytes":                    {DataURI("image/jpeg", make([]byte, 5<<20)), ErrTooManyBytes},
		"a GIF":                        {DataURI("image/gif", []byte("GIF89a and the rest of it")), ErrNotAJPEGOrPNG},
		"a WebP":                       {DataURI("image/webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8 ")), ErrNotAJPEGOrPNG},
		"nothing":                      {DataURI("image/png", nil), ErrNotAJPEGOrPNG},
		"a PNG cut short":              {DataURI("image/png", good[:len(good)/2]), ErrUnreadable},
		"a PNG cut inside its header":  {DataURI("image/png", good[:20]), ErrUnreadable},
		"a JPEG with no frame":         {DataURI("image/jpeg", []byte{0xff, 0xd8, 0xff, 0xd9}), ErrUnreadable},
		"a JPEG that says 0 wide":      {DataURI("image/jpeg", withJPEGSize(t, noise(t, 8, 8, "jpeg", 82), 0, 8)), ErrUnreadable},
		"a JPEG that says 0 high":      {DataURI("image/jpeg", withJPEGSize(t, noise(t, 8, 8, "jpeg", 82), 8, 0)), ErrUnreadable},
		"a PNG that says 0 wide":       {DataURI("image/png", withPNGSize(good, 0, 8)), ErrUnreadable},
		"not base64":                   {"data:image/png;base64,not base64 at all!", ErrUnreadable},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := DecodeDataURI(c.uri)
			if err == nil {
				_, err = Normalize(raw)
			}
			if !errors.Is(err, c.want) || err.Error() != c.want.Error() {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if (WhyUnreadable(err) != nil) != (c.want == ErrUnreadable) {
				t.Errorf("the decoder's reason: %v", WhyUnreadable(err))
			}
			if err := CheckDataURI(c.uri); err == nil {
				t.Error("CheckDataURI took it")
			}
		})
	}
	megabytes := DataURI("image/jpeg", make([]byte, 5<<20))
	if took := allocated(func() { _, _ = DecodeDataURI(megabytes) }); took > 64<<10 {
		t.Errorf("refusing 5 MiB of base64 allocated %d bytes", took)
	}
}

// Opening the heaviest picture the rule admits takes little: a megabyte or
// two with scaling it, in either format and through either way in.
func TestOpeningAPictureTakesLittle(t *testing.T) {
	for name, raw := range map[string][]byte{
		"PNG":                            noise(t, Size, Size, "png", 0),
		"JPEG":                           noise(t, Size, Size, "jpeg", 100),
		"an oblong PNG, which is scaled": noise(t, Size, 3, "png", 0),
		"a PNG of the most chunks":       withPNGChunks(noise(t, Size, Size, "png", 0), repeated(pngChunk("tEXt", nil), MaxPNGChunks-8)...),
	} {
		for way, in := range map[string]func([]byte) (string, error){"Normalize": Normalize, "Stylize": Stylize} {
			var err error
			took := allocated(func() { _, err = in(raw) })
			if err != nil {
				t.Fatalf("%s, %s: %v", name, way, err)
			}
			if took > 2<<20 {
				t.Errorf("%s, %s: allocated %d bytes", name, way, took)
			}
		}
	}
}

// Any bytes at all either are a picture by the rule or are refused in one of
// its sentences, and deciding which takes little.
func FuzzAnyBytesAreAPictureOrRefusedInWords(f *testing.F) {
	f.Add(noise(f, 20, 20, "png", 0))
	f.Add(noise(f, 20, 20, "jpeg", 82))
	f.Add(withPNGSize(noise(f, 8, 8, "png", 0), 100, 100))
	f.Add([]byte("GIF89a"))
	f.Add(withPNGChunks(noise(f, 20, 20, "png", 0), repeated(pngChunk("tEXt", nil), MaxPNGChunks-8)...))
	f.Add(withPNGChunks(noise(f, 20, 20, "png", 0), repeated(pngChunk("tIME", nil), 5400)...))
	f.Add(withPNGChunks(noise(f, 20, 20, "png", 0), repeated(pngChunk("IDAT", nil), 5400)...))
	f.Add(withJPEGSegment(noise(f, 20, 20, "jpeg", 82), 0xe1, []byte("Exif\x00\x00")))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var got string
		var err error
		took := allocated(func() { got, err = Normalize(raw) })
		if took > 3<<20 {
			t.Fatalf("allocated %d bytes for %d", took, len(raw))
		}
		if err != nil {
			var size tooManyPixels
			if !errors.Is(err, ErrTooManyBytes) && !errors.Is(err, ErrNotAJPEGOrPNG) && !errors.Is(err, ErrUnreadable) && !errors.As(err, &size) {
				t.Fatalf("refused in other words: %v", err)
			}
			return
		}
		if err := CheckDataURI(got); err != nil {
			t.Fatalf("what was made of it is refused: %v", err)
		}
	})
}
