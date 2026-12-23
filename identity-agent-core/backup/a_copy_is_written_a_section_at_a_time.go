package backup

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/atomicfile"
	"io"
	"os"
	"path/filepath"

	"identity-agent-core/iacrypto"
)

// A COPY IS WRITTEN A SECTION AT A TIME.
//
// A copy of an Identity Agent holds everything its data directory holds, and
// that is as large as whatever keeps a file there lets it grow. A copy that
// read every file, then serialised them all, sealed the whole, and framed the
// result held several times the data directory in memory at once. A device
// whose data had grown past a share of its memory was stopped by its own
// copy, and since the copy was owed again at every start, it was stopped at
// every start.
//
// So a copy written to a file is written a section at a time, and holds in
// memory a small constant and nothing the size of the data directory:
//
//   - each file, and each database's snapshot, is read as it is taken, and
//     its bytes go through the section's digest and into the sealed body as
//     they are read (payloadWriter, bodySealer). The sections that come from
//     the store as one value (the identity, its key log, its contacts) are
//     each held while they are written, and no more;
//   - the sealed body goes to a file beside the archive (bodyOnDisk). The
//     header names the body's digest and is signed over it, so it can only be
//     made once the body is whole; it is written first in a second file, the
//     body is copied after it, and that file is renamed into place only once
//     every check has passed on it;
//   - the checks read that file back a piece at a time (archiveOnDisk), as a
//     restore would: its framing, its header, the body's digest, and the body
//     opened under its content key, which must give back exactly the payload
//     that was written.
//
// The archive is the one EncodeArchive writes, byte for byte: the same
// framing, header, payload and AES-256-GCM body. Every restore reads it as it
// read every archive before. What is written in memory (CreateArchive) is
// written by the same code into a buffer, so there is one way an archive is
// made.

// payloadWriter writes the payload, a JSON array of {"name","data"} with the
// data in standard base64, exactly as SerializePayloadBundle does, to w as
// each section comes, and records each section's digest and size for the
// header. It is a sectionSink.
type payloadWriter struct {
	w        io.Writer
	plain    *iacrypto.Blake3Digest
	sections []SectionMeta
	// keyLog is the key log section, kept to find where the archive is signed
	// (theTipOfTheLogCollected). It comes from the store as one value, so it
	// is held anyway.
	keyLog []byte
	err    error
}

func newPayloadWriter(w io.Writer) *payloadWriter {
	return &payloadWriter{w: w, plain: iacrypto.NewBlake3Digest(), sections: []SectionMeta{}}
}

// Write is the payload's own bytes on their way to w; the first failure stays.
func (p *payloadWriter) Write(b []byte) (int, error) {
	if p.err != nil {
		return 0, p.err
	}
	p.plain.Write(b)
	n, err := p.w.Write(b)
	if err != nil {
		p.err = err
	}
	return n, err
}

func (p *payloadWriter) addSection(name string, data []byte) error {
	if name == KeyLogSection {
		p.keyLog = bytes.Clone(data)
	}
	if data == nil {
		// What SerializePayloadBundle writes for a section with no data.
		return p.nullSection(name)
	}
	return p.section(name, bytes.NewReader(data))
}

func (p *payloadWriter) nullSection(name string) error {
	if p.err != nil {
		return p.err
	}
	quoted, err := json.Marshal(name)
	if err != nil {
		return err
	}
	open := `,{"name":`
	if len(p.sections) == 0 {
		open = `[{"name":`
	}
	for _, part := range [][]byte{[]byte(open), quoted, []byte(`,"data":null}`)} {
		if _, err := p.Write(part); err != nil {
			return err
		}
	}
	dig, err := DigestSection(nil)
	if err != nil {
		return err
	}
	p.sections = append(p.sections, SectionMeta{Name: name, DigestBlake3QB64: dig})
	return nil
}

func (p *payloadWriter) addSectionFrom(name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return p.section(name, f)
}

func (p *payloadWriter) section(name string, r io.Reader) error {
	if p.err != nil {
		return p.err
	}
	quoted, err := json.Marshal(name)
	if err != nil {
		return err
	}
	open := `,{"name":`
	if len(p.sections) == 0 {
		open = `[{"name":`
	}
	if _, err := io.WriteString(p, open); err != nil {
		return err
	}
	if _, err := p.Write(quoted); err != nil {
		return err
	}
	if _, err := io.WriteString(p, `,"data":"`); err != nil {
		return err
	}
	enc := base64.NewEncoder(base64.StdEncoding, p)
	digest := iacrypto.NewBlake3Digest()
	n, err := io.Copy(io.MultiWriter(enc, digest), r)
	if err != nil {
		if p.err == nil {
			// A read that failed part way: the payload is cut, and nothing
			// further may be added to it.
			p.err = err
		}
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	if _, err := io.WriteString(p, `"}`); err != nil {
		return err
	}
	dig, err := digest.QB64()
	if err != nil {
		return err
	}
	p.sections = append(p.sections, SectionMeta{Name: name, DigestBlake3QB64: dig, SizePlaintext: int(n)})
	return nil
}

// close ends the array.
func (p *payloadWriter) close() error {
	end := "]"
	if len(p.sections) == 0 {
		end = "[]"
	}
	_, err := io.WriteString(p, end)
	return err
}

// sealedPayload is what sealing a payload leaves for the header and the
// checks.
type sealedPayload struct {
	sections []SectionMeta
	// ciphertextDigest is the digest of the body, ciphertext and tag.
	ciphertextDigest string
	// plain is the digest of the whole payload sealed, which the body must
	// open to (archiveOnDisk.opensTo).
	plain string
	// keyLog holds the key log section alone, for signing.
	keyLog *PayloadBundle
	// pointers are what the collection named outside the archive.
	pointers []ExternalDataPointer
}

// sealThePayload writes every section fill gives into body, sealed under bek
// and nonce.
func sealThePayload(bek, nonce []byte, body io.Writer, fill func(sectionSink) ([]ExternalDataPointer, error)) (*sealedPayload, error) {
	cipherDigest := iacrypto.NewBlake3Digest()
	sealer, err := newBodySealer(bek, nonce, io.MultiWriter(body, cipherDigest))
	if err != nil {
		return nil, err
	}
	p := newPayloadWriter(sealer)
	pointers, err := fill(p)
	if err != nil {
		return nil, err
	}
	if p.err != nil {
		return nil, p.err
	}
	if err := p.close(); err != nil {
		return nil, err
	}
	if err := sealer.Close(); err != nil {
		return nil, err
	}
	out := &sealedPayload{sections: p.sections, pointers: pointers,
		keyLog: &PayloadBundle{Sections: map[string][]byte{}, Ordered: []PayloadSection{}}}
	if out.ciphertextDigest, err = cipherDigest.QB64(); err != nil {
		return nil, err
	}
	if out.plain, err = p.plain.QB64(); err != nil {
		return nil, err
	}
	if p.keyLog != nil {
		out.keyLog.addSection(KeyLogSection, p.keyLog)
	}
	return out, nil
}

// archiveBody is where an archive's sealed body goes as it is written, and
// what puts the header before it once the header is made.
type archiveBody interface {
	io.Writer
	finish(m Manifest, tiers []string, snapshotType string) (*ExportResult, error)
}

// bodyInMemory holds the body in memory, for an archive that is returned as
// bytes.
type bodyInMemory struct{ bytes.Buffer }

func (b *bodyInMemory) finish(m Manifest, tiers []string, snapshotType string) (*ExportResult, error) {
	return finishArchive(m, b.Bytes(), tiers, snapshotType)
}

// bodyOnDisk writes the body to a file beside the archive, and the archive
// to another, which is renamed into place (placeTheArchive) only after its
// checks. Both names end archiveBeingWritten, so a device that stops part way
// leaves nothing read as an archive, and the next copy removes both.
type bodyOnDisk struct {
	dest  string
	f     *os.File
	w     *bufio.Writer
	clean []string
}

func newBodyOnDisk(dest string) (*bodyOnDisk, error) {
	path := dest + ".body" + archiveBeingWritten
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	return &bodyOnDisk{dest: dest, f: f, w: bufio.NewWriterSize(f, 64<<10), clean: []string{path}}, nil
}

func (b *bodyOnDisk) Write(p []byte) (int, error) { return b.w.Write(p) }

func (b *bodyOnDisk) finish(m Manifest, tiers []string, snapshotType string) (*ExportResult, error) {
	if err := b.w.Flush(); err != nil {
		return nil, err
	}
	head, err := encodeArchiveHead(m)
	if err != nil {
		return nil, err
	}
	path := b.dest + archiveBeingWritten
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	b.clean = append(b.clean, path)
	if _, err := b.f.Seek(0, io.SeekStart); err != nil {
		out.Close()
		return nil, err
	}
	n, err := out.Write(head)
	if err == nil {
		var copied int64
		copied, err = io.Copy(out, b.f)
		n += int(copied)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	// The body alone is no longer needed: the archive holds it.
	b.f.Close()
	os.Remove(b.clean[0])
	b.clean = b.clean[1:]
	return &ExportResult{Manifest: m, Size: n, Tiers: tiers, SnapshotType: snapshotType, onDisk: path}, nil
}

// discard removes whatever this body wrote. Safe to call after the archive
// was placed: by then there is nothing left of its own.
func (b *bodyOnDisk) discard() {
	b.f.Close()
	for _, p := range b.clean {
		os.Remove(p)
	}
	b.clean = nil
}

// placeTheArchive renames a finished, checked archive into place, so the
// file at its name is either the one that was there or the whole new one.
func placeTheArchive(result *ExportResult, dest string) error {
	if result.onDisk == "" {
		return errors.New("there is no archive written to put in place")
	}
	if err := os.Rename(result.onDisk, dest); err != nil {
		os.Remove(result.onDisk)
		return err
	}
	result.onDisk = ""
	// The name is on the disk too before anything records that the archive
	// is there: a record that outlived the name would speak of no file.
	return atomicfile.SyncDir(filepath.Dir(dest))
}

// encodeArchiveHead is the framing and header EncodeArchive writes before
// the body.
func encodeArchiveHead(m Manifest) ([]byte, error) {
	raw, err := EncodeArchive(&ArchiveFile{Manifest: m})
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// aFinishedArchive is a finished archive as the checks at creation read it:
// whole in memory, or in a file read a piece at a time.
type aFinishedArchive interface {
	// header is the archive's framing and header read back. Its Ciphertext
	// is empty where the body is on disk.
	header() (*ArchiveFile, error)
	// ciphertextDigest is the digest of the body as it stands.
	ciphertextDigest() (string, error)
	// opensTo checks that the body opens under key, and that what it opens
	// to is what was collected (held).
	opensTo(key []byte, held atCreation) error
}

func theFinishedArchive(result *ExportResult) aFinishedArchive {
	if result.apart != nil {
		return result.apart
	}
	if result.onDisk != "" {
		return &archiveOnDisk{path: result.onDisk}
	}
	return &archiveInMemory{raw: result.Bytes}
}

type archiveInMemory struct{ raw []byte }

func (a *archiveInMemory) header() (*ArchiveFile, error) { return DecodeArchive(a.raw) }

func (a *archiveInMemory) ciphertextDigest() (string, error) {
	arch, err := DecodeArchive(a.raw)
	if err != nil {
		return "", err
	}
	return CiphertextDigest(arch.Ciphertext)
}

func (a *archiveInMemory) opensTo(key []byte, held atCreation) error {
	arch, err := DecodeArchive(a.raw)
	if err != nil {
		return err
	}
	opened, err := decryptBody(key, arch)
	if err != nil {
		return fmt.Errorf("the archive could not be decrypted with its own content key: %w", err)
	}
	return whatCameBackIsWhatWasCollected(opened, &arch.Manifest, held.collected)
}

// archiveOnDisk reads an archive file a piece at a time.
type archiveOnDisk struct{ path string }

// open reads the framing and header, and leaves the file at the body.
func (a *archiveOnDisk) open() (*os.File, *ArchiveFile, int64, error) {
	f, err := os.Open(a.path)
	if err != nil {
		return nil, nil, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, 0, err
	}
	var frame [8]byte
	if _, err := io.ReadFull(f, frame[:]); err != nil {
		f.Close()
		return nil, nil, 0, fmt.Errorf("archive too short")
	}
	if string(frame[:4]) != IABMagic {
		f.Close()
		return nil, nil, 0, fmt.Errorf("invalid magic: want %s", IABMagic)
	}
	n := int64(binary.BigEndian.Uint32(frame[4:8]))
	if 8+n > info.Size() {
		f.Close()
		return nil, nil, 0, fmt.Errorf("manifest length exceeds file size")
	}
	head := make([]byte, 8+n)
	copy(head, frame[:])
	if _, err := io.ReadFull(f, head[8:]); err != nil {
		f.Close()
		return nil, nil, 0, err
	}
	arch, err := DecodeArchive(head)
	if err != nil {
		f.Close()
		return nil, nil, 0, err
	}
	return f, arch, info.Size() - 8 - n, nil
}

func (a *archiveOnDisk) header() (*ArchiveFile, error) {
	f, arch, _, err := a.open()
	if err != nil {
		return nil, err
	}
	f.Close()
	return arch, nil
}

func (a *archiveOnDisk) ciphertextDigest() (string, error) {
	f, _, _, err := a.open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	d := iacrypto.NewBlake3Digest()
	if _, err := io.Copy(d, bufio.NewReaderSize(f, 64<<10)); err != nil {
		return "", err
	}
	return d.QB64()
}

// opensTo opens the body under key a piece at a time. What it opens to is
// never held: it is read as a restore reads it, section by section, and each
// section must be the one the header names, with its digest and size
// (theSectionsAreTheHeaders); and the whole must be exactly the payload that
// was sealed (held.plain), so each section holds what was collected.
func (a *archiveOnDisk) opensTo(key []byte, held atCreation) error {
	f, arch, n, err := a.open()
	if err != nil {
		return err
	}
	defer f.Close()
	return aBodyOpensTo(arch, f, n, key, held)
}

// aBodyOpensTo opens the n bytes of sealed body at body under key, a piece at
// a time, against the header arch: see archiveOnDisk.opensTo.
func aBodyOpensTo(arch *ArchiveFile, body io.Reader, n int64, key []byte, held atCreation) error {
	if held.plain == "" {
		return errors.New("nothing was kept of what was written to compare the archive with")
	}
	nonce, err := DecodeB64(arch.Manifest.PayloadNonceB64)
	if err != nil {
		return err
	}
	pr, pw := io.Pipe()
	read := make(chan error, 1)
	go func() {
		err := theSectionsAreTheHeaders(bufio.NewReader(pr), arch.Manifest.Sections)
		// Whatever is left is drained, so the opener is never left waiting.
		io.Copy(io.Discard, pr)
		read <- err
	}()
	d := iacrypto.NewBlake3Digest()
	oerr := openBody(key, nonce, bufio.NewReaderSize(body, 64<<10), n, io.MultiWriter(d, pw))
	pw.CloseWithError(oerr)
	rerr := <-read
	if oerr != nil {
		return fmt.Errorf("the archive could not be decrypted with its own content key: %w", oerr)
	}
	if rerr != nil {
		return fmt.Errorf("integrity check failed: %w", rerr)
	}
	got, err := d.QB64()
	if err != nil {
		return err
	}
	if got != held.plain {
		return errors.New("the archive opened to something other than what was written")
	}
	return nil
}

// theSectionsAreTheHeaders reads a payload as SerializePayloadBundle writes
// it, a piece at a time, and checks that its sections are those the header
// names, in order, each with its digest and size: what ValidateSections
// checks of a payload held whole. It reads only that form, which is the one
// this package writes; anything else is refused.
func theSectionsAreTheHeaders(r *bufio.Reader, want []SectionMeta) error {
	expect := func(lit string) error {
		for i := 0; i < len(lit); i++ {
			b, err := r.ReadByte()
			if err != nil {
				return fmt.Errorf("the payload ends early: %w", err)
			}
			if b != lit[i] {
				return fmt.Errorf("the payload is not in the form it is written in")
			}
		}
		return nil
	}
	if err := expect("["); err != nil {
		return err
	}
	if b, err := r.Peek(1); err == nil && b[0] == ']' {
		r.ReadByte()
		if len(want) != 0 {
			return fmt.Errorf("section count mismatch")
		}
	} else {
		for i := 0; ; i++ {
			if err := expect(`{"name":`); err != nil {
				return err
			}
			name, err := readAJSONString(r)
			if err != nil {
				return err
			}
			if err := expect(`,"data":`); err != nil {
				return err
			}
			digest := iacrypto.NewBlake3Digest()
			size, err := readBase64Data(r, digest)
			if err != nil {
				return err
			}
			if err := expect("}"); err != nil {
				return err
			}
			if i >= len(want) {
				return fmt.Errorf("section count mismatch: the payload holds more than the header's %d", len(want))
			}
			dig, err := digest.QB64()
			if err != nil {
				return err
			}
			if name != want[i].Name {
				return fmt.Errorf("section order mismatch at %d: %s vs %s", i, want[i].Name, name)
			}
			if dig != want[i].DigestBlake3QB64 || size != int64(want[i].SizePlaintext) {
				return fmt.Errorf("digest mismatch for section %s", name)
			}
			b, err := r.ReadByte()
			if err != nil {
				return fmt.Errorf("the payload ends early: %w", err)
			}
			if b == ']' {
				if i+1 != len(want) {
					return fmt.Errorf("section count mismatch: manifest %d vs payload %d", len(want), i+1)
				}
				break
			}
			if b != ',' {
				return fmt.Errorf("the payload is not in the form it is written in")
			}
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return fmt.Errorf("the payload goes on after its end")
	}
	return nil
}

// maxSectionName is the longest section name read; a name is a path.
const maxSectionName = 64 << 10

// readAJSONString reads one JSON string, its quotes included.
func readAJSONString(r *bufio.Reader) (string, error) {
	raw := []byte{}
	escaped := false
	for {
		b, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("the payload ends early: %w", err)
		}
		raw = append(raw, b)
		if len(raw) > maxSectionName {
			return "", errors.New("a section's name is too long")
		}
		if len(raw) == 1 {
			if b != '"' {
				return "", errors.New("the payload is not in the form it is written in")
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if b == '\\' {
			escaped = true
			continue
		}
		if b == '"' {
			break
		}
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", err
	}
	return s, nil
}

// readBase64Data reads a section's data, null or a base64 string, decoding
// it into w a piece at a time, and answers its size.
func readBase64Data(r *bufio.Reader, w io.Writer) (int64, error) {
	b, err := r.Peek(1)
	if err != nil {
		return 0, fmt.Errorf("the payload ends early: %w", err)
	}
	if b[0] == 'n' {
		lit := make([]byte, 4)
		if _, err := io.ReadFull(r, lit); err != nil || string(lit) != "null" {
			return 0, errors.New("the payload is not in the form it is written in")
		}
		return 0, nil
	}
	if c, _ := r.ReadByte(); c != '"' {
		return 0, errors.New("the payload is not in the form it is written in")
	}
	var size int64
	pending := make([]byte, 0, 64<<10)
	out := make([]byte, 48<<10)
	decode := func(final bool) error {
		n := len(pending) / 4 * 4
		if !final && n == len(pending) && n > 0 {
			// The last quad may be the padded one: it waits for the end.
			n -= 4
		}
		if final && n != len(pending) {
			return errors.New("a section's data is not base64")
		}
		for off := 0; off < n; {
			k := min(n-off, len(out)/3*4)
			m, err := base64.StdEncoding.Decode(out, pending[off:off+k])
			if err != nil {
				return errors.New("a section's data is not base64")
			}
			// Padding may only end the data.
			if m < k/4*3 && (!final || off+k != n) {
				return errors.New("a section's data is not base64")
			}
			w.Write(out[:m])
			size += int64(m)
			off += k
		}
		pending = append(pending[:0], pending[n:]...)
		return nil
	}
	for {
		chunk, err := r.ReadSlice('"')
		done := err == nil
		if err != nil && err != bufio.ErrBufferFull {
			return 0, fmt.Errorf("the payload ends early: %w", err)
		}
		if done {
			chunk = chunk[:len(chunk)-1]
		}
		pending = append(pending, chunk...)
		if err := decode(done); err != nil {
			return 0, err
		}
		if done {
			return size, nil
		}
	}
}
