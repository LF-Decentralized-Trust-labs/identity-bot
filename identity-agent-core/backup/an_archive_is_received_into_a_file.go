package backup

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// aroundAnArchive is the most that may stand before the archive in a push, and
// the most that may stand after it.
const aroundAnArchive = 64 << 10

// PushNotReadable is a push that is not what PushRequest describes, or that
// ended before its end.
type PushNotReadable struct{ why error }

func (e *PushNotReadable) Error() string {
	return "the backup sent here cannot be read: " + e.why.Error()
}
func (e *PushNotReadable) Unwrap() error { return e.why }

// ReadPush reads a PushRequest up to its archive and returns who it is from and
// the archive, still to be read. The identity has to stand before the archive,
// as every Identity Agent sends it, so that nobody is made to take in an archive
// before knowing whose it is.
//
// The archive's reader gives io.EOF only once the whole request has been read
// and is well formed, and the archive is as long as the request says. Anything
// else is a PushNotReadable.
func ReadPush(body io.Reader) (identityAID string, archive io.Reader, err error) {
	unreadable := func(err error) (string, io.Reader, error) {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return "", nil, &PushNotReadable{err}
	}
	head := json.NewDecoder(io.LimitReader(body, aroundAnArchive))
	if open, err := head.Token(); err != nil {
		return unreadable(err)
	} else if open != json.Delim('{') {
		return unreadable(errors.New("it is no JSON object"))
	}
	push := &pushedArchive{seen: map[string]bool{}}
	for {
		name, value, err := push.next(head)
		if err != nil {
			return unreadable(err)
		}
		if name == "archive_b64" {
			break
		}
		if name == "identity_aid" {
			if err := json.Unmarshal(value, &identityAID); err != nil {
				return unreadable(err)
			}
		}
	}
	if !push.seen["identity_aid"] {
		return unreadable(errors.New("it does not say which identity it is from before its archive"))
	}
	rest := bufio.NewReaderSize(io.MultiReader(head.Buffered(), body), 32<<10)
	for _, want := range []byte(`:"`) {
		b, err := rest.ReadByte()
		for err == nil && (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
			b, err = rest.ReadByte()
		}
		if err != nil {
			return unreadable(err)
		}
		if b != want {
			return unreadable(errors.New("its archive is no text"))
		}
	}
	push.rest = rest
	push.bytes = base64.NewDecoder(base64.StdEncoding, &upToTheQuote{r: rest})
	return identityAID, push, nil
}

// pushedArchive is the archive of a push. See ReadPush.
type pushedArchive struct {
	rest  *bufio.Reader
	bytes io.Reader
	seen  map[string]bool
	size  int64 // what the request says; 0 when it does not
	n     int64
	ended error
}

// next reads one field, and only the name of the archive's own. No request may
// name a field twice, since two readers could then believe different ones.
func (a *pushedArchive) next(d *json.Decoder) (name string, value json.RawMessage, err error) {
	key, err := d.Token()
	if err != nil {
		return "", nil, err
	}
	name, isName := key.(string)
	if !isName {
		return "", nil, errors.New("it carries no archive")
	}
	if a.seen[name] {
		return "", nil, fmt.Errorf("it says %s twice", name)
	}
	a.seen[name] = true
	if name == "archive_b64" {
		return name, nil, nil
	}
	if err := d.Decode(&value); err != nil {
		return "", nil, err
	}
	if name == "archive_size" {
		err = json.Unmarshal(value, &a.size)
	}
	return name, value, err
}

func (a *pushedArchive) Read(p []byte) (int, error) {
	if a.ended != nil {
		return 0, a.ended
	}
	n, err := a.bytes.Read(p)
	a.n += int64(n)
	if err == io.EOF {
		err = a.checkWhatFollows()
	}
	if err != nil {
		a.ended = io.EOF
		if err != io.EOF {
			a.ended = &PushNotReadable{err}
		}
	}
	return n, a.ended
}

// checkWhatFollows reads what stands after the archive, and is io.EOF when
// that is well formed and agrees with it.
func (a *pushedArchive) checkWhatFollows() error {
	tail, err := io.ReadAll(io.LimitReader(a.rest, aroundAnArchive+1))
	if err != nil {
		return err
	}
	if len(tail) > aroundAnArchive {
		return errors.New("too much follows its archive")
	}
	// `,"archive_size":3}` is the end of an object. Put after a first field,
	// it is a whole one.
	whole := append([]byte(`{"":0`), tail...)
	if !json.Valid(whole) {
		return io.ErrUnexpectedEOF
	}
	d := json.NewDecoder(bytes.NewReader(whole))
	if _, err := d.Token(); err != nil {
		return err
	}
	for d.More() {
		if _, _, err := a.next(d); err != nil {
			return err
		}
	}
	if a.size != 0 && a.size != a.n {
		return fmt.Errorf("it says its archive is %d bytes, and %d arrived", a.size, a.n)
	}
	return io.EOF
}

// upToTheQuote reads up to the quote that ends a JSON string, takes that too,
// and has then ended for good. A request that ends first is cut short. What
// base64.NewDecoder passes over is refused here: a line break in the text, and
// anything after its padding.
type upToTheQuote struct {
	r      *bufio.Reader
	padded bool
	ended  bool
}

func (u *upToTheQuote) Read(p []byte) (int, error) {
	if u.ended {
		return 0, io.EOF
	}
	for n := range p {
		b, err := u.r.ReadByte()
		switch {
		case err == io.EOF:
			return n, io.ErrUnexpectedEOF
		case err != nil:
			return n, err
		case b == '"':
			u.ended = true
			return n, io.EOF
		case b < ' ' || u.padded && b != '=':
			return n, errors.New("its archive is not base64")
		}
		u.padded = b == '='
		p[n] = b
	}
	return len(p), nil
}

// roomIsAskedEvery is how much of an archive is written between two looks at
// the room that is left.
const roomIsAskedEvery = 16 << 20

// whileThereIsRoom stops an archive that would eat into what this machine
// keeps free: one whose size was not said, or several that arrive at once,
// each of which would have fitted alone.
type whileThereIsRoom struct {
	r     io.Reader
	offer Offer
	dir   string
	since int64
}

func (w *whileThereIsRoom) Read(p []byte) (int, error) {
	if w.since >= roomIsAskedEvery {
		if err := w.offer.RoomFor(w.dir, 0); err != nil {
			return 0, err
		}
		w.since = 0
	}
	n, err := w.r.Read(p)
	w.since += int64(n)
	return n, err
}
