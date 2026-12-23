package backup

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"identity-agent-core/atomicfile"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"identity-agent-core/backup/remote"
	"identity-agent-core/iacrypto"
	"identity-agent-core/internal/boundedread"
)

// AN ARCHIVE FOR A DESTINATION LEAVES THROUGH A FILE.
//
// An archive sent to a destination is as large as what the device holds,
// and a complete one is owed to each destination when it is added, once a
// month, and each time the owners change. It is made as a copy to carry is
// (a_copy_to_carry_leaves_through_a_file.go): a section at a time, its
// sealed body in one file in a working folder and its header in memory, and
// every check made on that header and that file. Then:
//
//   - a complete archive is one pass over what the device holds;
//   - one that holds only what changed is two. The first reads every section
//     for its digest and holds none (digestsOfEverySection); what differs
//     from the digest recorded for it is picked. The second writes the
//     sections picked. What is recorded afterwards is the digest of each
//     section as it was written. A section that changed between the passes
//     and was not picked keeps the digest it had, so it differs again at the
//     next run and is sent then;
//   - the state of the chain names every section's digest and is named in
//     the header, so it is worked out once the body is written and before
//     the header is made (ExportRequest.onceSealed);
//   - each destination is given the archive to read, header first and the
//     file after it, and how long it is (remote.Archive). A folder is written
//     a piece at a time, under a name no archive has until it is whole. A
//     paired machine is sent the request it was always sent, byte for byte,
//     its base64 written as the file is read (PairedPusher.Push);
//   - the file is removed when the run ends, however it ends, and what a
//     process that was stopped left of one is removed at the next start.
//
// The archive is the one EncodeArchive writes, byte for byte.

// Size is how many bytes the archive is, header and body.
func (a *archiveInTwoParts) Size() int64 {
	info, err := os.Stat(a.body)
	if err != nil {
		return int64(len(a.head))
	}
	return int64(len(a.head)) + info.Size()
}

// Open gives the archive's bytes from their beginning: the header, then the
// body from its file.
func (a *archiveInTwoParts) Open() (io.ReadCloser, error) {
	f, err := os.Open(a.body)
	if err != nil {
		return nil, err
	}
	return &headThenBody{r: io.MultiReader(bytes.NewReader(a.head), bufio.NewReaderSize(f, 64<<10)), f: f}, nil
}

type headThenBody struct {
	r io.Reader
	f *os.File
}

func (h *headThenBody) Read(p []byte) (int, error) { return h.r.Read(p) }
func (h *headThenBody) Close() error               { return h.f.Close() }

// toSend is the archive a run made, as a destination is given it.
func (r *ExportResult) toSend() remote.Archive {
	if r.apart != nil {
		return r.apart
	}
	return remote.InMemory(r.Bytes)
}

// digestsOfEverySection reads every section a collection gives for its
// digest and its size, and holds none of them. It is a sectionSink.
type digestsOfEverySection struct {
	order   []string
	digests map[string]string
	sizes   map[string]int64
}

func (d *digestsOfEverySection) note(name, digest string, size int64) {
	if d.digests == nil {
		d.digests, d.sizes = map[string]string{}, map[string]int64{}
	}
	if _, seen := d.digests[name]; !seen {
		d.order = append(d.order, name)
	}
	d.digests[name], d.sizes[name] = digest, size
}

func (d *digestsOfEverySection) addSection(name string, data []byte) error {
	dig, err := DigestSection(data)
	if err != nil {
		return err
	}
	d.note(name, dig, int64(len(data)))
	return nil
}

func (d *digestsOfEverySection) addSectionFrom(name, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	digest := iacrypto.NewBlake3Digest()
	n, err := io.Copy(digest, bufio.NewReaderSize(f, 64<<10))
	if err != nil {
		return err
	}
	dig, err := digest.QB64()
	if err != nil {
		return err
	}
	d.note(name, dig, n)
	return nil
}

// whatADeltaCarries picks, from the digests a first pass read, the sections
// an archive of what changed holds: those FilterDeltaBundle would keep. It
// answers the names and how many bytes they were.
func (d *digestsOfEverySection) whatADeltaCarries(prev *DeltaState, tiers []string) (picked map[string]bool, bytes int64) {
	includeTier23 := tierSetIncludes23(tiers)
	recorded := map[string]string{}
	if prev != nil && prev.SectionDigests != nil {
		recorded = prev.SectionDigests
	}
	picked = map[string]bool{}
	for _, name := range d.order {
		switch {
		case tier1SectionNames[name]:
		case includeTier23 && recorded[name] != d.digests[name]:
		default:
			continue
		}
		picked[name] = true
		bytes += d.sizes[name]
	}
	return picked, bytes
}

// onlyThese passes on the sections picked and leaves the others unread. It
// is a sectionSink.
type onlyThese struct {
	picked map[string]bool
	to     sectionSink
}

func (o onlyThese) addSection(name string, data []byte) error {
	if !o.picked[name] {
		return nil
	}
	return o.to.addSection(name, data)
}

func (o onlyThese) addSectionFrom(name, path string) error {
	if !o.picked[name] {
		// Not opened. One that is gone is found so by whoever reads it.
		return nil
	}
	return o.to.addSectionFrom(name, path)
}

// betweenTheTwoPasses lets a test change what the device holds between the
// pass that reads every section's digest and the pass that writes those
// picked. Nil outside tests.
var betweenTheTwoPasses func()

// whatIsRecordedOfEachSection is the digest to record for every section
// after an archive was written: for a section written, the digest of what
// was written; for one a first pass read and left out, the digest that pass
// read, which is the one recorded already for any section a delta could
// have carried.
func whatIsRecordedOfEachSection(first *digestsOfEverySection, picked map[string]bool, written []SectionMeta) map[string]string {
	out := map[string]string{}
	if first != nil {
		for name, dig := range first.digests {
			if !picked[name] {
				out[name] = dig
			}
		}
	}
	for _, sec := range written {
		out[sec.Name] = sec.DigestBlake3QB64
	}
	return out
}

// writeAnArchiveWholeFrom is writeAnArchiveWhole for an archive given to be
// read: written a piece at a time under a name no archive has, put on the
// disk, and renamed into place.
func writeAnArchiveWholeFrom(path string, archive remote.Archive) error {
	// A name of its own, so two writers of one archive's name never share a
	// file. It ends archiveBeingWritten, which no listing answers.
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*"+archiveBeingWritten)
	if err != nil {
		return err
	}
	tmp := f.Name()
	err = copyAnArchive(f, archive)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	// The name is on the disk too before the destination is recorded as
	// holding the archive.
	return atomicfile.SyncDir(filepath.Dir(path))
}

// anArchiveLeftBeingWrittenIsStaleAfter is how long a file under a name that
// ends archiveBeingWritten may go unwritten before it is what a run that
// never ended left. One being written is written to all the time.
const anArchiveLeftBeingWrittenIsStaleAfter = time.Hour

// removeWhatWasLeftBeingWritten removes from a folder archives are written
// to what a run that never ended left under such a name.
func removeWhatWasLeftBeingWritten(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), archiveBeingWritten) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > anArchiveLeftBeingWrittenIsStaleAfter {
			os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// copyAnArchive writes an archive to w a piece at a time, and refuses one
// that was not as long as it said.
func copyAnArchive(w io.Writer, archive remote.Archive) error {
	r, err := archive.Open()
	if err != nil {
		return err
	}
	defer r.Close()
	n, err := io.CopyBuffer(struct{ io.Writer }{w}, r, make([]byte, 256<<10))
	if err != nil {
		return err
	}
	if n != archive.Size() {
		return fmt.Errorf("the archive was %d bytes and said it was %d", n, archive.Size())
	}
	return nil
}

// pushLocalDestination writes the archive into a folder a person chose.
func (s *Service) pushLocalDestination(d Destination, result *ExportResult) error {
	if d.LocalPath == "" {
		return fmt.Errorf("no path configured")
	}
	if err := os.MkdirAll(d.LocalPath, 0o755); err != nil {
		return fmt.Errorf("create %s: %w", d.LocalPath, err)
	}
	removeWhatWasLeftBeingWritten(d.LocalPath)
	name := fmt.Sprintf("backup-%s-%s.iab", result.SnapshotType,
		time.Now().UTC().Format("20060102-150405"))
	full := filepath.Join(d.LocalPath, name)
	// Whole or not there: a folder a person keeps backups in must never hold
	// one cut short at the name of an archive.
	if err := writeAnArchiveWholeFrom(full, result.toSend()); err != nil {
		return fmt.Errorf("write %s: %w", full, err)
	}
	return nil
}

// A PAIRED MACHINE IS SENT ITS REQUEST AS THE ARCHIVE IS READ.
//
// The request is PushRequest as encoding/json writes it, byte for byte, so a
// machine that holds archives reads what it always read. It is written in
// three parts: what comes before the archive, the archive in standard base64
// as it is read, and what comes after. Its length is known before a byte is
// sent, so it goes as one body of that length.

// aPushStandsStillFor is how long a request to a paired machine may go
// without a byte of it being taken to send, or of its answer arriving,
// before it is given up. There is no limit on the whole: an archive is as
// large as its data, and a line is as slow as it is. Once the last of it is
// taken, the machine has this long to answer.
var aPushStandsStillFor = 2 * time.Minute

// thePushRequestAround is PushRequest's JSON either side of the archive.
func thePushRequestAround(identityAID string, size int64, sentAt string) (before, after []byte, err error) {
	// A mark no base64 holds, where the archive goes.
	const mark = "\x00"
	whole, err := json.Marshal(PushRequest{
		ProtocolVersion: 1,
		IdentityAID:     identityAID,
		ArchiveB64:      mark,
		SentAt:          sentAt,
	})
	if err != nil {
		return nil, nil, err
	}
	quoted, _ := json.Marshal(mark)
	at := bytes.Index(whole, quoted)
	if at < 0 {
		return nil, nil, errors.New("the request to a paired machine could not be written")
	}
	// Up to and with the quote that opens the archive, and from the quote
	// that closes it.
	before = append([]byte{}, whole[:at+1]...)
	rest := whole[at+len(quoted)-1:]
	// The size is written by the same encoder, in its place.
	const sizeWas = `"archive_size":0`
	sizeAt := bytes.Index(rest, []byte(sizeWas))
	if sizeAt < 0 {
		return nil, nil, errors.New("the request to a paired machine could not be written")
	}
	after = append([]byte{}, rest[:sizeAt]...)
	after = append(after, fmt.Sprintf(`"archive_size":%d`, size)...)
	after = append(after, rest[sizeAt+len(sizeWas):]...)
	return before, after, nil
}

// aPushedBody is one reading of the request to a paired machine: what comes
// before the archive, the archive in base64 as it is read, and what comes
// after.
type aPushedBody struct {
	io.Reader
	raw     io.ReadCloser
	pr      *io.PipeReader
	written chan struct{}
	once    sync.Once
}

// Close stops the reading of the archive and waits until it has stopped.
func (b *aPushedBody) Close() error {
	b.once.Do(func() {
		b.pr.Close()
		<-b.written
		b.raw.Close()
	})
	return nil
}

// aBodyThatCarries opens the archive and answers the request's body around
// it. The base64 is written into a pipe as the archive is read, and the
// request reads the other end.
func aBodyThatCarries(archive remote.Archive, before, after []byte) (*aPushedBody, error) {
	raw, err := archive.Open()
	if err != nil {
		return nil, err
	}
	size := archive.Size()
	pr, pw := io.Pipe()
	written := make(chan struct{})
	go func() {
		defer close(written)
		enc := base64.NewEncoder(base64.StdEncoding, pw)
		n, err := io.CopyBuffer(struct{ io.Writer }{enc}, raw, make([]byte, 192<<10))
		if err == nil && n != size {
			err = fmt.Errorf("the archive was %d bytes and said it was %d", n, size)
		}
		if cerr := enc.Close(); err == nil {
			err = cerr
		}
		pw.CloseWithError(err)
	}()
	return &aPushedBody{
		Reader:  io.MultiReader(bytes.NewReader(before), pr, bytes.NewReader(after)),
		raw:     raw,
		pr:      pr,
		written: written,
	}, nil
}

// movesOrIsGivenUp cancels a request once nothing of it has moved for
// aPushStandsStillFor.
type movesOrIsGivenUp struct {
	mu     sync.Mutex
	timer  *time.Timer
	cancel context.CancelFunc
	stood  bool
}

func newMovesOrIsGivenUp(cancel context.CancelFunc) *movesOrIsGivenUp {
	m := &movesOrIsGivenUp{cancel: cancel}
	m.timer = time.AfterFunc(aPushStandsStillFor, func() {
		m.mu.Lock()
		m.stood = true
		m.mu.Unlock()
		cancel()
	})
	return m
}

func (m *movesOrIsGivenUp) moved() { m.timer.Reset(aPushStandsStillFor) }

func (m *movesOrIsGivenUp) stop() bool {
	m.timer.Stop()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stood
}

type readsAndSaysItMoved struct {
	r io.Reader
	m *movesOrIsGivenUp
	// c is closed with it, when there is one.
	c io.Closer
}

func (r readsAndSaysItMoved) Close() error {
	if r.c == nil {
		return nil
	}
	return r.c.Close()
}

func (r readsAndSaysItMoved) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if n > 0 {
		r.m.moved()
	}
	return n, err
}

// Push transmits ciphertext to POST {pairedURL}/api/backup/receive.
//
// identityAID says whose archive this is, and leaving it out was a real fault
// rather than an omission of detail. PushRequest has always had the field and
// this function never set it, so every archive from every identity arrived
// nameless — and the receiving side filed nameless archives in one directory.
// Two identities backing up to the same machine therefore overwrote each
// other, which is the normal case rather than an exceptional one: a household
// has more identities than always-on computers.
//
// It stayed invisible because nothing looked. The receiving side accepted
// whatever it was given, so a push with no sender succeeded exactly like a
// push with one, and a round trip with a single identity proved nothing about
// the case with two.
//
// The archive is given to be read and is never held whole (above).
func (p *PairedPusher) Push(pairedURL, identityAID string, archive remote.Archive) error {
	if identityAID == "" {
		return fmt.Errorf("refusing to push an archive that does not say whose it is: " +
			"a destination files archives by identity, and a nameless one would " +
			"either be refused or overwrite somebody else's")
	}
	size := archive.Size()
	before, after, err := thePushRequestAround(identityAID, size, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	watch := newMovesOrIsGivenUp(cancel)
	defer watch.stop()

	// The request's body is read from the archive's beginning each time the
	// request is made, which is more than once when the machine answers with
	// a redirect or the connection it was sent on had gone stale. Whatever
	// ends this, the reading of the file has stopped before the file is
	// closed and its folder removed.
	var made []*aPushedBody
	var makingMu sync.Mutex
	defer func() {
		makingMu.Lock()
		defer makingMu.Unlock()
		for _, b := range made {
			b.Close()
		}
	}()
	theBody := func() (io.ReadCloser, error) {
		b, err := aBodyThatCarries(archive, before, after)
		if err != nil {
			return nil, err
		}
		makingMu.Lock()
		made = append(made, b)
		makingMu.Unlock()
		return readsAndSaysItMoved{m: watch, r: b, c: b}, nil
	}

	url := trimSlash(pairedURL) + "/api/backup/receive"
	body, err := theBody()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, body)
	if err != nil {
		return err
	}
	req.GetBody = theBody
	req.ContentLength = int64(len(before)) + int64(base64.StdEncoding.EncodedLen(int(size))) + int64(len(after))
	req.Header.Set("Content-Type", "application/json")

	// The client's own limit is on the whole request, which an archive of any
	// size on a slow line outlasts. This request is given up when it stands
	// still instead.
	client := *p.Client
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		if watch.stop() {
			return fmt.Errorf("push to %s: nothing moved for %s, so it was given up", url, aPushStandsStillFor)
		}
		return fmt.Errorf("push to %s: %w", url, err)
	}
	defer resp.Body.Close()
	answer := readsAndSaysItMoved{r: resp.Body, m: watch}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("push failed %d: %s", resp.StatusCode, boundedread.Snippet(answer))
	}
	var receipt PushResponse
	if err := boundedread.Decode(answer, boundedread.Document, &receipt); err != nil {
		return err
	}
	if !receipt.Received {
		return fmt.Errorf("destination declined: %s", receipt.Message)
	}
	return nil
}
