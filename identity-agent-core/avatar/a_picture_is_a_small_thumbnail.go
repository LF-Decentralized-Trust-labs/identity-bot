package avatar

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"
)

// A picture is a small thumbnail.
//
// It is what other people receive of an identity, in an introduction and in a
// contact list, and it is deliberately low in detail: Size pixels a side. The
// device that picks a picture makes it that small before sending it. So an
// Identity Agent takes only a small picture, from its owner and from anybody
// else, and never opens a large one. The rules, which every way into this
// package keeps through one function, open:
//
//  1. A picture is a still JPEG or PNG. Any other format is refused.
//  2. A picture is at most MaxSourceBytes of bytes. That is decided from the
//     length of the base64 it arrives as, before the base64 is decoded.
//  3. A picture is at most Size pixels wide and Size pixels high. That is
//     read from its header, before any of it is decoded.
//  4. A PNG is made of at most MaxPNGChunks chunks. That is counted from the
//     chunks' own headers, before any of it is decoded.
//  5. A picture that passes 1 to 4 is opened, and one that cannot be read is
//     refused. Opening it takes little, a megabyte or two with scaling it:
//     its pixels are at most Size by Size and its parts are few.
//  6. Only the picture's pixels are kept. A picture that is taken is written
//     again from its pixels, Size by Size, in the format it came in, so
//     nothing else its file carried is stored or sent to anybody.
//  7. Every refusal is one sentence that says what to send.
//
// MaxSourceBytes is chosen from what a picture of Size by Size pixels weighs
// at its most: 40 KB as an 8-bit PNG with transparency and 26 KB as a JPEG
// at the highest quality, both of noise, which no picture of anything is.
// A photograph at that size is under 20 KB as a PNG and 2 KB as a JPEG.
//
// The limits of this design, and which kind each is:
//
//   - A picture larger than Size a side is not scaled down by the Identity
//     Agent. Accepted by design: the device that holds the original scales
//     it, so an Identity Agent on a small machine never opens a large picture.
//   - A PNG of Size by Size at 16 bits a channel can be over MaxSourceBytes
//     and is then refused. Accepted by design: nothing is lost at this size
//     by sending 8 bits.
//   - A PNG that carries an animation gives its still picture, which is all
//     the decoder reads. Accepted by design.
//   - A PNG of more than MaxPNGChunks chunks is refused, though the format
//     allows it. Accepted by design: a picture of this size is written in a
//     handful.
//   - A JPEG that is saved after it changed is written again, and a JPEG
//     loses a little detail each time it is written. Accepted by design: a
//     save that sends back the stored picture leaves it as it is, so this
//     happens once for each picture a person picks.
//   - A picture already kept that is a picture by this rule is left as it
//     is: it is not written again from its pixels. Accepted by design.
//   - A picture kept from before this rule that is not a picture by it is
//     not kept any longer: when the Identity Agent starts, the profile's is
//     replaced by a generated one and a contact's is cleared, and the person
//     picks theirs again. Accepted by design: it is never opened to scale it.

// MaxSourceBytes is the most bytes a picture may have.
const MaxSourceBytes = 64 << 10

// MaxPNGChunks is the most chunks a PNG picture may be made of. What opening
// a PNG takes is set by its pixels and by how many chunks it is made of, so
// both are bounded. A PNG of Size by Size
// is a header, an end, at most a dozen chunks that describe it and its pixels
// in a few pieces; 64 leaves room for every kind of chunk the format defines
// and for pixels written in pieces of a kilobyte.
const MaxPNGChunks = 64

// The refusals of a picture, in the words a person is shown.
var (
	// ErrTooManyBytes refuses a picture over MaxSourceBytes.
	ErrTooManyBytes = fmt.Errorf("that picture is larger than %d KB; send one of at most %d by %d pixels", MaxSourceBytes>>10, Size, Size)
	// ErrNotAJPEGOrPNG refuses a picture in another format.
	ErrNotAJPEGOrPNG = errors.New("a picture is a JPEG or a PNG, and that is neither")
	// ErrUnreadable refuses a JPEG or PNG that cannot be read. The decoder's
	// own reason is not part of the words; WhyUnreadable gives it for a log.
	ErrUnreadable = errors.New("could not read that picture; send another one")
)

// tooManyPixels refuses a picture over Size a side, and says its size.
type tooManyPixels struct{ width, height int }

func (e tooManyPixels) Error() string {
	return fmt.Sprintf("that picture is %d by %d pixels; a picture is at most %d by %d, so make it smaller before sending it",
		e.width, e.height, Size, Size)
}

// unreadablePicture is ErrUnreadable with the decoder's reason beside it.
type unreadablePicture struct{ why error }

func (unreadablePicture) Error() string        { return ErrUnreadable.Error() }
func (unreadablePicture) Is(target error) bool { return target == ErrUnreadable }
func unreadable(why error) error               { return unreadablePicture{why} }

// WhyUnreadable is the decoder's reason for an ErrUnreadable, or nil for any
// other error. It is for a log, never for an answer.
func WhyUnreadable(err error) error {
	var u unreadablePicture
	if errors.As(err, &u) {
		return u.why
	}
	return nil
}

var (
	jpegStart = []byte{0xff, 0xd8, 0xff}
	pngStart  = []byte("\x89PNG\r\n\x1a\n")
)

// Check reports whether raw is a picture by rules 1 to 5: a nil error means
// it is one, and has been opened to find out.
func Check(raw []byte) error {
	_, _, err := open(raw)
	return err
}

// measure keeps rules 1 to 4, decoding nothing but the header, and says which
// of the two formats raw is.
func measure(raw []byte) (format string, err error) {
	if len(raw) > MaxSourceBytes {
		return "", ErrTooManyBytes
	}
	var cfg image.Config
	switch {
	case bytes.HasPrefix(raw, jpegStart):
		format = "jpeg"
		cfg, err = jpeg.DecodeConfig(bytes.NewReader(raw))
	case bytes.HasPrefix(raw, pngStart):
		format = "png"
		if n := pngChunks(raw); n > MaxPNGChunks {
			return "", unreadable(fmt.Errorf("a PNG of more than %d chunks", MaxPNGChunks))
		}
		cfg, err = png.DecodeConfig(bytes.NewReader(raw))
	default:
		return "", ErrNotAJPEGOrPNG
	}
	if err != nil {
		return "", unreadable(err)
	}
	if cfg.Width < 1 || cfg.Height < 1 {
		return "", unreadable(fmt.Errorf("a picture %d by %d pixels", cfg.Width, cfg.Height))
	}
	if cfg.Width > Size || cfg.Height > Size {
		return "", tooManyPixels{cfg.Width, cfg.Height}
	}
	return format, nil
}

// pngChunks counts the chunks of a PNG up to its end chunk, from their own
// headers, stopping one past MaxPNGChunks. It reads eight bytes of each and
// sets nothing aside. A chunk that runs past the end of raw ends the count:
// the decoder refuses that file itself.
func pngChunks(raw []byte) int {
	n := 0
	for at := len(pngStart); at+8 <= len(raw) && n <= MaxPNGChunks; n++ {
		length := int(binary.BigEndian.Uint32(raw[at:]))
		if string(raw[at+4:at+8]) == "IEND" {
			return n + 1
		}
		if length < 0 || length > len(raw) {
			return n + 1
		}
		at += 12 + length // length, type, data, checksum
	}
	return n
}

// Taken is Normalize for a picture as it is stored and sent: a data URI, or
// bare base64. What comes back is the picture as it is kept.
func Taken(s string) (string, error) {
	raw, err := DecodeDataURI(s)
	if err != nil {
		return "", err
	}
	return Normalize(raw)
}

// CheckDataURI is Check for a picture as it is stored and sent: a data URI,
// or bare base64. For a picture that is kept or passed on as it is, such as
// one received from another Identity Agent.
func CheckDataURI(s string) error {
	raw, err := DecodeDataURI(s)
	if err != nil {
		return err
	}
	return Check(raw)
}

// DecodeDataURI unwraps what DataURI produced. It also accepts bare base64, so
// a client that sends unwrapped bytes still works, and base64 broken into
// lines. A picture over MaxSourceBytes is refused from the length of its
// base64, spaces and line ends not counted, before any of it is decoded.
func DecodeDataURI(s string) ([]byte, error) {
	if i := strings.Index(s, ";base64,"); i >= 0 {
		s = s[i+len(";base64,"):]
	}
	spaces := 0
	for i := 0; i < len(s); i++ {
		if isSpace(s[i]) {
			spaces++
		}
	}
	if base64.StdEncoding.DecodedLen(len(s)-spaces) > MaxSourceBytes+2 {
		return nil, ErrTooManyBytes
	}
	if spaces > 0 {
		s = strings.Map(func(r rune) rune {
			if r < 0x80 && isSpace(byte(r)) {
				return -1
			}
			return r
		}, s)
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, unreadable(err)
	}
	if len(raw) > MaxSourceBytes {
		return nil, ErrTooManyBytes
	}
	return raw, nil
}

// open is the one way a picture is opened: checked by its header first, then
// decoded by the decoder of its own format.
func open(raw []byte) (image.Image, string, error) {
	format, err := measure(raw)
	if err != nil {
		return nil, "", err
	}
	var img image.Image
	if format == "jpeg" {
		img, err = jpeg.Decode(bytes.NewReader(raw))
	} else {
		img, err = png.Decode(bytes.NewReader(raw))
	}
	if err != nil {
		return nil, "", unreadable(err)
	}
	return img, format, nil
}

func isSpace(c byte) bool { return c == ' ' || c == '\n' || c == '\r' || c == '\t' }
