package backup

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"

	"identity-agent-core/iacrypto"
)

// A COPY TO CARRY LEAVES THROUGH A FILE.
//
// The copy an owner's device carries away (a_copy_only_its_owners_can_open.go)
// is as large as what the device holds. It is made as the copy kept on this
// device is (a_copy_is_written_a_section_at_a_time.go), a section at a time,
// and holds in memory a small constant:
//
//   - the sealed body goes to one file in a working folder of its own
//     (leavingPrefix) in the data directory. Not the exports folder: the next
//     copy kept on this device removes every half-written file there;
//   - the header names the body's digest and is signed over it, so it is made
//     once the body is whole, and is kept in memory: it is small;
//   - every check a copy to carry has is made on that header and that file
//     together, read a piece at a time: the body's digest, the body opened
//     under its content key to exactly what was written, that it is complete
//     and only its owners can open it, and its identity's signature;
//   - it is sent header first and the file after it, which are the archive's
//     bytes in their order. Nothing joins them in a second file, so making it
//     needs room for one archive and not two;
//   - the folder is removed however the handing over ends, and what a process
//     that was stopped left of one is removed at the next start
//     (SweepUpEveryAbandoned). It is never carried in a backup (skipReason).
//
// The archive is the one EncodeArchive writes, byte for byte.

// leavingPrefix begins the name of the working folder a copy to carry is
// written in. It holds a sealed body and nothing readable.
const leavingPrefix = ".leaving-"

// bodyKeptApart writes the body to a file in a working folder of its own and
// keeps the header in memory. It is an archiveBody.
type bodyKeptApart struct {
	dir  string
	path string
	f    *os.File
	w    *bufio.Writer
	n    int64
	done bool
}

func newBodyKeptApart(dataDir string) (*bodyKeptApart, error) {
	dir, err := os.MkdirTemp(dataDir, leavingPrefix)
	if err != nil {
		return nil, fmt.Errorf("make room for the copy: %w", err)
	}
	inUse(dir)
	path := filepath.Join(dir, "body")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		noLongerInUse(dir)
		os.RemoveAll(dir)
		return nil, err
	}
	var out io.Writer = f
	if aBodyKeptApartIsWrittenThrough != nil {
		out = aBodyKeptApartIsWrittenThrough(f)
	}
	return &bodyKeptApart{dir: dir, path: path, f: f, w: bufio.NewWriterSize(out, 64<<10)}, nil
}

// aBodyKeptApartIsWrittenThrough lets a test stand between the body and its
// file, to have the volume run out part way. Nil outside tests.
var aBodyKeptApartIsWrittenThrough func(io.Writer) io.Writer

func (b *bodyKeptApart) Write(p []byte) (int, error) {
	n, err := b.w.Write(p)
	b.n += int64(n)
	return n, err
}

func (b *bodyKeptApart) finish(m Manifest, tiers []string, snapshotType string) (*ExportResult, error) {
	err := b.w.Flush()
	if err == nil {
		err = b.f.Sync()
	}
	// Closed before anything reads it back or removes it: a file that is open
	// cannot be removed everywhere.
	if cerr := b.f.Close(); err == nil {
		err = cerr
	}
	b.done = true
	if err != nil {
		return nil, err
	}
	head, err := encodeArchiveHead(m)
	if err != nil {
		return nil, err
	}
	return &ExportResult{Manifest: m, Size: len(head) + int(b.n), Tiers: tiers, SnapshotType: snapshotType,
		apart: &archiveInTwoParts{head: head, body: b.path, dir: b.dir}}, nil
}

// discard removes the body and its folder.
func (b *bodyKeptApart) discard() {
	if !b.done {
		b.f.Close()
		b.done = true
	}
	noLongerInUse(b.dir)
	os.RemoveAll(b.dir)
}

// archiveInTwoParts is a finished archive whose header is in memory and whose
// body is a file. It is aFinishedArchive.
type archiveInTwoParts struct {
	head []byte
	body string
	dir  string
}

func (a *archiveInTwoParts) header() (*ArchiveFile, error) { return DecodeArchive(a.head) }

func (a *archiveInTwoParts) ciphertextDigest() (string, error) {
	f, err := os.Open(a.body)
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

func (a *archiveInTwoParts) opensTo(key []byte, held atCreation) error {
	arch, err := a.header()
	if err != nil {
		return err
	}
	f, err := os.Open(a.body)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	return aBodyOpensTo(arch, f, info.Size(), key, held)
}

// remove removes the body and its folder.
func (a *archiveInTwoParts) remove() {
	noLongerInUse(a.dir)
	os.RemoveAll(a.dir)
}

// digests reads the body once and answers its own digest and the digest of
// the whole archive, header and body in their order.
func (a *archiveInTwoParts) digests() (ciphertext, whole string, size int64, err error) {
	f, err := os.Open(a.body)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()
	c, w := iacrypto.NewBlake3Digest(), iacrypto.NewBlake3Digest()
	w.Write(a.head)
	n, err := io.Copy(io.MultiWriter(c, w), bufio.NewReaderSize(f, 64<<10))
	if err != nil {
		return "", "", 0, err
	}
	if ciphertext, err = c.QB64(); err != nil {
		return "", "", 0, err
	}
	if whole, err = w.QB64(); err != nil {
		return "", "", 0, err
	}
	return ciphertext, whole, int64(len(a.head)) + n, nil
}

// withItsDigestRead is a finished archive whose body's digest was read a
// moment ago, with the digest of the whole, so that the last checks before
// it leaves and the digest that is sent with it come from one reading.
type withItsDigestRead struct {
	*archiveInTwoParts
	ciphertext string
}

func (a withItsDigestRead) ciphertextDigest() (string, error) { return a.ciphertext, nil }

// ACopyToCarry is a complete archive only its owners can open, made and
// checked and waiting in a file to be handed over. Whoever is given one
// closes it, which removes the file.
type ACopyToCarry struct {
	Manifest Manifest
	// Size is how many bytes the archive is.
	Size int64
	// Digest is the Blake3-256 digest of those bytes, qb64.
	Digest string
	// VerifiedAtCreation and RecoveryByApproval are ExportResult's.
	VerifiedAtCreation bool
	RecoveryByApproval string

	parts *archiveInTwoParts
	once  sync.Once
}

// WriteTo writes the archive's bytes to w: the header, then the body from
// its file a piece at a time.
func (c *ACopyToCarry) WriteTo(w io.Writer) (int64, error) {
	n, err := w.Write(c.parts.head)
	if err != nil {
		return int64(n), err
	}
	f, err := os.Open(c.parts.body)
	if err != nil {
		return int64(n), err
	}
	defer f.Close()
	// Through a buffer of this function's own, so that no writer's ReadFrom
	// decides how much is held at once.
	sent, err := io.CopyBuffer(struct{ io.Writer }{w}, f, make([]byte, 256<<10))
	return int64(n) + sent, err
}

// Close removes the file the copy waits in. It may be called more than once.
func (c *ACopyToCarry) Close() error {
	c.once.Do(c.parts.remove)
	return nil
}

// createArchiveApart makes an archive the way CreateArchive does, its body
// written to a file in a working folder of the data directory as its sections
// are collected, and its header kept in memory. The archive is checked
// (checkAtCreation). The caller removes it. only, where it is given, names
// the sections it holds, and the others are left unread.
func (c *Collector) createArchiveApart(opts CollectOptions, req ExportRequest, only map[string]bool) (*ExportResult, error) {
	if err := req.hasAWayIn(); err != nil {
		return nil, err
	}
	body, err := newBodyKeptApart(c.DataDir)
	if err != nil {
		return nil, err
	}
	// Removed unless it is answered, a panic on the way included.
	made := false
	defer func() {
		if !made {
			body.discard()
		}
	}()
	result, err := c.createArchive(opts, req, body, func(sink sectionSink) ([]ExternalDataPointer, error) {
		if only != nil {
			sink = onlyThese{picked: only, to: sink}
		}
		return c.collectInto(opts, sink)
	}, nil)
	if err != nil {
		return nil, err
	}
	made = true
	return result, nil
}

// ErrTheOwnersChangedMeanwhile is that the owners changed while a copy to
// carry was made, twice running. Nothing was handed over: a copy sealed to
// the owners before would be one an owner brought in since cannot open, and
// one an owner removed since still can. Whoever asked asks again.
var ErrTheOwnersChangedMeanwhile = errors.New("the owners changed while the copy was being made, " +
	"so it was not handed over; ask again")

// whileACopyToCarryWaits lets a test see or change the body's file between
// its being written and its checks ("written"), and between the checks at
// creation and the last ones before it leaves ("checked"). Nil outside tests.
var whileACopyToCarryWaits func(stage, body string)

// ExportForTheOwnersDevice makes a complete archive that only an owner can
// open, to be handed to the caller, who closes what it is given.
//
// It is given no seed, words or passphrase, so the only ways in it can have
// are the owners' sealed keys. It goes to no destination and leaves the delta
// chain alone (ReasonToCarry). It is made through a file and never held whole
// (above). Before it is handed over, the header and the file themselves are
// checked, not the record of what was meant to be written: they must be a
// full archive that restores on its own, that only an owner can open, and
// that its identity signed. A later change that breaks any of those is
// refused here rather than handed over.
//
// The owners it is sealed to are those there are when it is handed over. If
// they changed while it was made it is dropped and made once more, and if
// they changed again nothing is handed over (ErrTheOwnersChangedMeanwhile).
//
// asked says whether a person asked for it or a front end did by itself
// (a_backup_that_did_not_finish_waits.go).
func (s *Service) ExportForTheOwnersDevice(asked WhoAsked) (*ACopyToCarry, error) {
	for try := 1; ; try++ {
		c, err := s.oneCopyToCarry(asked)
		if !errors.Is(err, errSealedToTheOwnersBefore) {
			return c, err
		}
		if try == 2 {
			return nil, ErrTheOwnersChangedMeanwhile
		}
		log.Printf("[backup] the owners changed while a copy for an owner's device was made; it is made once more")
	}
}

var errSealedToTheOwnersBefore = errors.New("the copy was sealed to the owners before a change")

func (s *Service) whoItSealsToNow() (string, error) {
	cfg, err := s.ConfigStore.LoadConfig()
	if err != nil {
		return "", err
	}
	return cfg.WhoItSealsTo(), nil
}

func (s *Service) oneCopyToCarry(asked WhoAsked) (*ACopyToCarry, error) {
	// With nothing else writing a copy on this device, so the two never use
	// the volume's free room together. Let go before anything is sent.
	copyOnThisDevice.Lock()
	defer copyOnThisDevice.Unlock()

	before, err := s.whoItSealsToNow()
	if err != nil {
		return nil, err
	}
	result, err := s.exportAskedBy("", "", "", "", nil, ReasonToCarry, asked)
	if err != nil {
		return nil, err
	}
	parts := result.apart
	if parts == nil {
		return nil, ErrNotComplete
	}
	handedOver := false
	defer func() {
		if !handedOver {
			parts.remove()
		}
	}()
	if whileACopyToCarryWaits != nil {
		whileACopyToCarryWaits("checked", parts.body)
	}
	ciphertext, whole, size, err := parts.digests()
	if err != nil {
		return nil, err
	}
	if err := checkTheOwnersCopy(withItsDigestRead{parts, ciphertext}, s.ArchiveSigner); err != nil {
		return nil, err
	}
	after, err := s.whoItSealsToNow()
	if err != nil {
		return nil, err
	}
	if after != before {
		return nil, errSealedToTheOwnersBefore
	}
	handedOver = true
	return &ACopyToCarry{Manifest: result.Manifest, Size: size, Digest: whole, parts: parts,
		VerifiedAtCreation: result.VerifiedAtCreation, RecoveryByApproval: result.RecoveryByApproval}, nil
}

// checkTheOwnersCopy reads the header of what is about to be sent and refuses
// anything but a complete archive only an owner can open, signed by its
// identity over the body that is there.
func checkTheOwnersCopy(finished aFinishedArchive, signer ArchiveSigner) error {
	arch, err := finished.header()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNotComplete, err)
	}
	if arch.Manifest.SnapshotType != SnapshotFull || !arch.Manifest.SelfSufficient {
		return ErrNotComplete
	}
	if !OnlyOwnersCanOpen(arch.Manifest) {
		return ErrOpenableWithoutTheOwner
	}
	if _, err := checkTheIdentitySignedIn(finished, nil, signer); err != nil {
		return fmt.Errorf("the archive's signature by its identity does not check, so it is not sent: %w", err)
	}
	return nil
}
