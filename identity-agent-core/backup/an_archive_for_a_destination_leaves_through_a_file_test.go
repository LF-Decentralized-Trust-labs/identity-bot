package backup

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/backup/remote"
	"identity-agent-core/iacrypto"
)

// theArchiveSentTo reads the archive a run sent to a folder: the one whose
// header is the run's. A run's result holds no bytes, since an archive for a
// destination is never held whole.
func theArchiveSentTo(t *testing.T, folder string, run *ExportResult) []byte {
	t.Helper()
	if len(run.Bytes) != 0 {
		t.Fatalf("a run to the destinations held its archive in memory: %d bytes", len(run.Bytes))
	}
	want, err := encodeArchiveHead(run.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(folder, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) >= len(want) && string(raw[:len(want)]) == string(want) {
			return raw
		}
	}
	t.Fatalf("the folder holds no archive with this run's header, among %d files", len(entries))
	return nil
}

// aMachineThatHoldsArchives stands in for a paired machine. It reads the
// request a piece at a time and keeps none of the archive: what came before
// it and after it, how many bytes it was and their digest.
type aMachineThatHoldsArchives struct {
	srv *httptest.Server

	mu            sync.Mutex
	around        []byte
	size          int64
	digest        string
	contentLength int64
	read          int64
	chunked       bool
}

func newAMachineThatHoldsArchives(t *testing.T) *aMachineThatHoldsArchives {
	t.Helper()
	m := &aMachineThatHoldsArchives{}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/backup/receive" || r.Method != http.MethodPost {
			http.Error(w, "not here", http.StatusNotFound)
			return
		}
		counted := &countingReader{r: r.Body}
		body := bufio.NewReaderSize(counted, 64<<10)
		const opens = `"archive_b64":"`
		var around []byte
		for !bytes.HasSuffix(around, []byte(opens)) {
			b, err := body.ReadByte()
			if err != nil {
				http.Error(w, "cut short", http.StatusBadRequest)
				return
			}
			around = append(around, b)
		}
		digest := iacrypto.NewBlake3Digest()
		n, err := io.Copy(digest, base64.NewDecoder(base64.StdEncoding, upToAQuote{body}))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rest, _ := io.ReadAll(body)
		qb64, _ := digest.QB64()
		m.mu.Lock()
		m.around, m.size, m.digest = append(around, rest...), n, qb64
		m.contentLength, m.read = r.ContentLength, counted.n
		m.chunked = len(r.TransferEncoding) > 0
		m.mu.Unlock()
		json.NewEncoder(w).Encode(PushResponse{Received: true, Message: "opaque archive stored"})
	}))
	t.Cleanup(m.srv.Close)
	return m
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// upToAQuote reads up to the quote that closes a JSON string of base64, and
// leaves the quote unread.
type upToAQuote struct{ r *bufio.Reader }

func (u upToAQuote) Read(p []byte) (int, error) {
	peeked, err := u.r.Peek(1)
	if err != nil {
		return 0, err
	}
	if peeked[0] == '"' {
		return 0, io.EOF
	}
	if len(p) > u.r.Buffered() {
		p = p[:u.r.Buffered()]
	}
	peeked, _ = u.r.Peek(len(p))
	if i := bytes.IndexByte(peeked, '"'); i >= 0 {
		peeked = peeked[:i]
	}
	n := copy(p, peeked)
	u.r.Discard(n)
	return n, nil
}

func digestOfAFile(t *testing.T, path string) (string, int64) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	d := iacrypto.NewBlake3Digest()
	n, err := io.Copy(d, f)
	if err != nil {
		t.Fatal(err)
	}
	qb64, _ := d.QB64()
	return qb64, n
}

var everyTier = []string{TierCritical, TierImportant, TierFull}

// When the owners change, a machine with destinations sends each a complete
// archive every owner now opens. With a data directory of 48 MiB, a folder
// and a paired machine to send to, it is made, checked and sent having
// allocated well under a tenth of that in all.
func TestAChangeOfOwnersSendsACompleteArchiveThatIsNeverHeldInMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("writes a data directory of 48 MiB")
	}
	svc, folder := anOwnedService(t)
	paired := newAMachineThatHoldsArchives(t)
	cfg, _ := svc.LoadConfig()
	cfg.Destinations = append(cfg.Destinations,
		Destination{ID: "p", Type: DestPairedAgent, Enabled: true, PairedURL: paired.srv.URL})
	if err := svc.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	const size = 48 << 20
	wrote := aLargeDataDirectory(t, svc.DataDir, size)

	if r, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer); err != nil || r.SnapshotType != SnapshotFull {
		t.Fatalf("the first archive: %v %+v", err, r)
	}
	founder, _ := MnemonicToBIP39Seed(testMnemonic, "")
	secondSeed, second := anotherOwner(t, 21)
	svc.sealsToNow(t, cfg.SealToPublicKeysB64[0], second)

	var run *ExportResult
	var err error
	allocated := allocatedDuring(func() {
		run, err = svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a complete archive of %d MiB, sent to a folder and a paired machine, allocated %.1f MiB",
		size>>20, float64(allocated)/(1<<20))
	if run.SnapshotType != SnapshotFull {
		t.Fatalf("the archive after a change of owners is %s", run.SnapshotType)
	}
	if allocated > size/10 {
		t.Fatalf("a complete archive of a data directory of %d MiB allocated %.1f MiB: it was held in memory",
			size>>20, float64(allocated)/(1<<20))
	}

	// What the folder holds is the archive, and every owner opens it to what
	// the device holds.
	sent := theArchiveSentTo(t, folder, run)
	if len(sent) < size {
		t.Fatalf("%d bytes were sent for a directory of %d", len(sent), size)
	}
	for who, seed := range map[string][]byte{"the founding owner": founder, "the owner brought in": secondSeed} {
		opened, manifest, err := OpenArchive(sent, OpenRequest{BIP39Seed: seed})
		if err != nil {
			t.Fatalf("%s cannot open it: %v", who, err)
		}
		if !manifest.SelfSufficient {
			t.Fatal("it does not restore on its own")
		}
		for rel, data := range wrote {
			if !bytes.Equal(opened.Sections[FileSectionPrefix+filepath.ToSlash(rel)], data) {
				t.Fatalf("%s came back different for %s", rel, who)
			}
		}
	}
	// The paired machine was sent those bytes, in the request it was always
	// sent, with its length said.
	wantDigest := DigestSectionMust(sent)
	paired.mu.Lock()
	defer paired.mu.Unlock()
	if paired.size != int64(len(sent)) || paired.digest != wantDigest {
		t.Fatalf("the paired machine was sent %d bytes with digest %s, and the folder holds %d with %s",
			paired.size, paired.digest, len(sent), wantDigest)
	}
	if paired.chunked || paired.contentLength != paired.read {
		t.Fatalf("the request said it was %d bytes and was %d (chunked %v)", paired.contentLength, paired.read, paired.chunked)
	}
	var said PushRequest
	if err := json.Unmarshal(paired.around, &said); err != nil {
		t.Fatalf("what stood around the archive is not the request: %v: %s", err, paired.around)
	}
	if said.ProtocolVersion != 1 || said.IdentityAID != svc.ownAID() || said.ArchiveSize != len(sent) || said.SentAt == "" {
		t.Fatalf("the request said %+v", said)
	}
	// Nothing of it is left on the device, and both destinations hold it.
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("the run left %v", left)
	}
	after, _ := svc.LoadConfig()
	for _, d := range after.Destinations {
		if d.LastError != "" || d.LastFullAt == "" || d.LastArchiveSize != int64(len(sent)) {
			t.Fatalf("destination %s is recorded as %+v", d.ID, d)
		}
	}
}

// The request to a paired machine is the one that was always sent, byte for
// byte: PushRequest as encoding/json writes it.
func TestAPairedMachineIsSentTheRequestItWasAlwaysSent(t *testing.T) {
	archive := make([]byte, 100_001)
	rand.Read(archive)
	var got []byte
	var length int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		length = r.ContentLength
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("the request is %q", ct)
		}
		json.NewEncoder(w).Encode(PushResponse{Received: true})
	}))
	defer srv.Close()
	if err := NewPairedPusher().Push(srv.URL+"/", "EAnIdentity", remote.InMemory(archive)); err != nil {
		t.Fatal(err)
	}
	var said PushRequest
	if err := json.Unmarshal(got, &said); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(PushRequest{ProtocolVersion: 1, IdentityAID: "EAnIdentity",
		ArchiveB64: EncodeB64(archive), ArchiveSize: len(archive), SentAt: said.SentAt})
	if !bytes.Equal(got, want) {
		t.Fatalf("the request is not the one that was always sent: %d bytes, want %d", len(got), len(want))
	}
	if length != int64(len(want)) {
		t.Fatalf("the request said it was %d bytes and was %d", length, len(want))
	}
}

// A paired machine that takes the request and then says nothing is given up
// once nothing has moved for the time allowed, and one that is slow and
// still taking it is not, however long the whole takes.
func TestAPushThatStandsStillIsGivenUp(t *testing.T) {
	was := aPushStandsStillFor
	aPushStandsStillFor = 300 * time.Millisecond
	t.Cleanup(func() { aPushStandsStillFor = was })

	release := make(chan struct{})
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-release
	}))
	defer silent.Close()
	defer close(release)
	began := time.Now()
	err := NewPairedPusher().Push(silent.URL, "EAnIdentity", remote.InMemory([]byte("sealed")))
	if err == nil || !strings.Contains(err.Error(), "nothing moved") {
		t.Fatalf("a push that stood still ended with %v", err)
	}
	if took := time.Since(began); took > 10*time.Second {
		t.Fatalf("it was given up after %s", took)
	}

	// Slow, and moving: five seconds in all, which is longer than it may
	// stand still, and never still for that long.
	aPushStandsStillFor = 2 * time.Second
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 64<<10)
		for {
			if _, err := io.ReadFull(r.Body, buf); err != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		json.NewEncoder(w).Encode(PushResponse{Received: true})
	}))
	defer slow.Close()
	began = time.Now()
	if err := NewPairedPusher().Push(slow.URL, "EAnIdentity", remote.InMemory(make([]byte, 48<<20))); err != nil {
		t.Fatalf("a push that was slow and moving was given up after %s: %v", time.Since(began), err)
	}
	if took := time.Since(began); took < aPushStandsStillFor {
		t.Fatalf("the slow push took %s, which proves nothing about one that outlasts %s", took, aPushStandsStillFor)
	}
}

// A section that changes between the pass that reads every digest and the
// pass that writes what changed is never lost: one that was picked is sent
// as it is when it is written, and recorded as that; one that was not picked
// keeps its record, differs at the next run, and is sent then.
func TestASectionChangedBetweenTheTwoPassesIsSentByTheNextRun(t *testing.T) {
	svc, folder := anOwnedService(t)
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(svc.DataDir, "notes"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(svc.DataDir, "notes", name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(want string) map[string][]byte {
		t.Helper()
		r, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
		if err != nil {
			t.Fatal(err)
		}
		if r.SnapshotType != want {
			t.Fatalf("the archive is %s, want %s", r.SnapshotType, want)
		}
		opened, _, err := OpenArchive(theArchiveSentTo(t, folder, r), OpenRequest{Mnemonic: testMnemonic})
		if err != nil {
			t.Fatal(err)
		}
		if ds, _ := svc.ConfigStore.LoadDeltaState(); ds.VerifyChain() != nil || ds.ChainDigestQB64 != r.Manifest.DeltaStateDigestQB64 {
			t.Fatalf("the chain's state is not the one the archive names")
		}
		return opened.Sections
	}
	const a, b, c = FileSectionPrefix + "notes/a.txt", FileSectionPrefix + "notes/b.txt", FileSectionPrefix + "notes/c.txt"
	write("a.txt", "a, first")
	write("b.txt", "b, first")
	write("c.txt", "c, first")
	if all := run(SnapshotFull); string(all[a]) != "a, first" || string(all[b]) != "b, first" || string(all[c]) != "c, first" {
		t.Fatal("the complete archive does not hold the three files")
	}

	// a changes before the run. Between its passes a changes again, and b,
	// which the first pass read unchanged, changes too.
	write("a.txt", "a, second")
	betweenTheTwoPasses = func() {
		write("a.txt", "a, third")
		write("b.txt", "b, second")
	}
	t.Cleanup(func() { betweenTheTwoPasses = nil })
	changed := run(SnapshotDelta)
	betweenTheTwoPasses = nil
	if string(changed[a]) != "a, third" {
		t.Fatalf("a was sent as %q, and it was %q when it was written", changed[a], "a, third")
	}
	if _, sent := changed[b]; sent {
		t.Fatal("b was not picked and was sent")
	}
	if _, sent := changed[c]; sent {
		t.Fatal("c never changed and was sent")
	}

	// The next run sends b, which missed the last one, and not a, which is
	// recorded as it was written.
	next := run(SnapshotDelta)
	if string(next[b]) != "b, second" {
		t.Fatalf("b changed between the passes of the last run and this one sent %q", next[b])
	}
	if _, sent := next[a]; sent {
		t.Fatal("a was sent again, though it was recorded as it was written")
	}
	if _, sent := next[c]; sent {
		t.Fatal("c never changed and was sent")
	}
}

// With no room for the archive, none is made, nothing is removed, and each
// destination's own record says why it was not sent one.
func TestAnArchiveForTheDestinationsWithNoRoomIsRecordedAgainstEach(t *testing.T) {
	svc, folder := anOwnedService(t)
	thisMuchIsFree(t, 1<<20)
	_, err := svc.exportWithReason("", "", "", "", everyTier, ReasonDailyTimer)
	var noRoom *ErrNoRoomForACopy
	if !errors.As(err, &noRoom) {
		t.Fatalf("with no room the run ended with %v", err)
	}
	if entries, _ := os.ReadDir(folder); len(entries) != 0 {
		t.Fatalf("something was sent: %d files", len(entries))
	}
	if left := leftOfACopyToCarry(svc.DataDir); len(left) > 0 {
		t.Fatalf("the run left %v", left)
	}
	cfg, _ := svc.LoadConfig()
	d := cfg.Destinations[0]
	if !strings.Contains(d.LastError, noRoom.Error()) || d.FailedInARow != 1 || d.LastTriedAt == "" || d.LastSuccessAt != "" {
		t.Fatalf("the destination is recorded as %+v", d)
	}
	if ds, _ := svc.ConfigStore.LoadDeltaState(); ds.LastFullAt != "" {
		t.Fatal("the chain moved for an archive that was never made")
	}
}

// A paired machine that answers with a permanent redirect is sent the
// request again where it points, with the archive read from its beginning.
func TestAPairedMachineThatRedirectsIsSentTheArchiveWhereItPoints(t *testing.T) {
	archive := make([]byte, 300001)
	rand.Read(archive)
	var got PushRequest
	end := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		json.NewEncoder(w).Encode(PushResponse{Received: true})
	}))
	defer end.Close()
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, end.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer front.Close()

	if err := NewPairedPusher().Push(front.URL, "EAmadeUpIdentity", remote.InMemory(archive)); err != nil {
		t.Fatalf("a paired machine behind a permanent redirect: %v", err)
	}
	sent, err := base64.StdEncoding.DecodeString(got.ArchiveB64)
	if err != nil || !bytes.Equal(sent, archive) {
		t.Fatalf("where it pointed was sent %d bytes (%v), want the archive's %d", len(sent), err, len(archive))
	}
}
