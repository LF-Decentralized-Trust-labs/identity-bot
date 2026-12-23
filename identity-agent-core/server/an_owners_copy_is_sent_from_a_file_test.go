package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"identity-agent-core/backup"
	"identity-agent-core/recovery"
)

// leftOfAnOwnersCopy lists what a copy made through a file has left in the
// data directory.
func leftOfAnOwnersCopy(dir string) []string {
	left, _ := filepath.Glob(filepath.Join(dir, ".leaving-*"))
	return left
}

// someDataToCarry writes size bytes of files nothing compresses into the
// machine's data directory.
func someDataToCarry(t *testing.T, s *CoreServer, size int) {
	t.Helper()
	dir := filepath.Join(s.DataDir, "kept")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	piece := make([]byte, 1<<20)
	for i := 0; i*len(piece) < size; i++ {
		rand.Read(piece)
		if err := os.WriteFile(filepath.Join(dir, "piece-"+strconv.Itoa(i)+".bin"), piece, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// byAPerson is the body of a request a person pressed for.
const byAPerson = `{"asked":"by-a-person"}`

// theRefusal reads the code and details of a refusal.
func theRefusal(t *testing.T, body io.Reader) ErrorResponse {
	t.Helper()
	var refused ErrorResponse
	if err := json.NewDecoder(body).Decode(&refused); err != nil {
		t.Fatalf("the refusal is not one a front end can read: %v", err)
	}
	return refused
}

// The copy is asked for over a real connection, as a front end asks: the
// length and digest named are those of the bytes that arrive, the owner's
// words restore it, status says a copy was handed over, and nothing of the
// file it was sent from is left.
func TestAnOwnersCopySentFromAFileArrivesWholeAndNamesItsLengthAndDigest(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	someDataToCarry(t, s, 3<<20)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	srv := httptest.NewServer(s.buildRouter())
	defer srv.Close()

	req := asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, byAPerson, seed, "", time.Time{})
	out, err := http.NewRequest("POST", srv.URL+ownersCopyRoute, strings.NewReader(byAPerson))
	if err != nil {
		t.Fatal(err)
	}
	out.Header = req.Header.Clone()
	resp, err := srv.Client().Do(out)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("the copy did not arrive whole: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the owner's copy was refused: %d %s", resp.StatusCode, raw)
	}
	if resp.ContentLength != int64(len(raw)) || len(raw) < 3<<20 {
		t.Fatalf("Content-Length %d for %d bytes", resp.ContentLength, len(raw))
	}
	if digest, _ := backup.DigestSection(raw); resp.Header.Get(ArchiveDigestHeader) != digest {
		t.Fatal("the digest named is not the digest of the bytes that arrived")
	}
	if _, err := recovery.RestoreFromArchive(raw, recovery.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("the owner's words do not restore what arrived: %v", err)
	}
	// The last byte reaches the caller before the answer's own ending does:
	// the file is removed and the handing over recorded a moment after.
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := s.backupService().Status()
		if err != nil {
			t.Fatal(err)
		}
		handedOver := status.OwnersCopy != nil && status.OwnersCopy.LastHandedOverAt != "" && status.OwnersCopy.LastFailure == ""
		left := leftOfAnOwnersCopy(s.DataDir)
		if handedOver && len(left) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the copy arrived it left %v, and status says %+v", left, status.OwnersCopy)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// stopsReading takes the answer's first bytes and then says it is gone, as a
// connection that was closed does.
type stopsReading struct {
	*httptest.ResponseRecorder
	left int
}

func (c *stopsReading) Write(p []byte) (int, error) {
	if len(p) > c.left {
		c.left = 0
		return 0, net.ErrClosed
	}
	c.left -= len(p)
	return len(p), nil
}

// The caller goes away part way through: the file is removed, status says
// the copy was not handed over, and the next one asked for arrives whole.
func TestAnOwnersCopyWhoseCallerGoesAwayLeavesNoFileAndTheNextArrives(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	someDataToCarry(t, s, 3<<20)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	// The two are asked within a second, and a signed request is taken once:
	// the bodies make them two requests.
	ask := func(w http.ResponseWriter, body string) {
		s.buildRouter().ServeHTTP(w, asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, body, seed, "", time.Time{}))
	}

	gone := &stopsReading{ResponseRecorder: httptest.NewRecorder(), left: 1 << 20}
	ask(gone, "")
	if left := leftOfAnOwnersCopy(s.DataDir); len(left) > 0 {
		t.Fatalf("a copy whose caller went away left %v", left)
	}
	status, _ := s.backupService().Status()
	if status.OwnersCopy == nil || status.OwnersCopy.LastFailure == "" || status.OwnersCopy.LastHandedOverAt != "" {
		t.Fatalf("status does not say the copy was not handed over: %+v", status.OwnersCopy)
	}
	if len(status.DidNotFinish) != 0 {
		t.Fatalf("a caller going away is recorded as a copy left unfinished: %+v", status.DidNotFinish)
	}

	w := httptest.NewRecorder()
	ask(w, byAPerson)
	if w.Code != http.StatusOK {
		t.Fatalf("the next copy was refused: %d %s", w.Code, w.Body)
	}
	if _, err := recovery.RestoreFromArchive(w.Body.Bytes(), recovery.OpenRequest{Mnemonic: sealTestMnemonic}); err != nil {
		t.Fatalf("the next copy does not restore: %v", err)
	}
	status, _ = s.backupService().Status()
	if status.OwnersCopy == nil || status.OwnersCopy.LastHandedOverAt == "" || status.OwnersCopy.LastFailure != "" {
		t.Fatalf("status does not say the next copy was handed over: %+v", status.OwnersCopy)
	}
}

// A copy that takes longer to send than the server allows any answer is not
// cut off while its caller keeps reading: the time allowed is put off at each
// piece. Here the whole answer is allowed a quarter of a second, and a caller
// that reads for a second and a half receives all of it. One that stops
// reading is given up on.
func TestAnOwnersCopyIsNotCutOffWhileItsCallerKeepsReading(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	someDataToCarry(t, s, 8<<20)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)

	stall := anOwnersCopyMayStallFor
	anOwnersCopyMayStallFor = time.Second
	t.Cleanup(func() { anOwnersCopyMayStallFor = stall })

	srv := httptest.NewUnstartedServer(s.buildRouter())
	srv.Config.WriteTimeout = 250 * time.Millisecond
	srv.Start()
	defer srv.Close()

	ask := func(ctx context.Context) *http.Response {
		req := asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, "", seed, "", time.Time{})
		out, err := http.NewRequestWithContext(ctx, "POST", srv.URL+ownersCopyRoute, nil)
		if err != nil {
			t.Fatal(err)
		}
		out.Header = req.Header.Clone()
		resp, err := srv.Client().Do(out)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("the owner's copy was refused: %d", resp.StatusCode)
		}
		return resp
	}

	// Reads slowly, and for much longer than the server allows an answer.
	resp := ask(context.Background())
	var got bytes.Buffer
	piece := make([]byte, 256<<10)
	began := time.Now()
	for {
		n, err := resp.Body.Read(piece)
		got.Write(piece[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("the copy was cut off after %d of %d bytes and %s: %v", got.Len(), resp.ContentLength, time.Since(began), err)
		}
		time.Sleep(40 * time.Millisecond)
	}
	resp.Body.Close()
	if took := time.Since(began); took < time.Second {
		t.Fatalf("the copy was read in %s, so the server's limit was never reached", took)
	}
	if int64(got.Len()) != resp.ContentLength {
		t.Fatalf("%d of %d bytes arrived", got.Len(), resp.ContentLength)
	}
	if digest, _ := backup.DigestSection(got.Bytes()); resp.Header.Get(ArchiveDigestHeader) != digest {
		t.Fatal("what arrived is not the archive named")
	}

	// Stops reading: the server gives up on it, and the file is removed.
	resp = ask(context.Background())
	if _, err := io.ReadFull(resp.Body, piece); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, _ := s.backupService().Status()
		if status.OwnersCopy != nil && status.OwnersCopy.LastFailure != "" && len(leftOfAnOwnersCopy(s.DataDir)) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("a caller that stopped reading still holds the copy's file: %v, %+v",
				leftOfAnOwnersCopy(s.DataDir), status.OwnersCopy)
		}
		time.Sleep(50 * time.Millisecond)
	}
	resp.Body.Close()
}

// What a front end must tell apart is told by its code: no room, and a copy
// that did not finish and is not tried again yet. A person's
// asking is given the one try.
func TestAnOwnersCopyThatCannotBeMadeNowSaysWhyByCode(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	ask := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		s.buildRouter().ServeHTTP(w, asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, body, seed, "", time.Time{}))
		return w
	}

	// The last one did not finish: this start finds it begun and never
	// ended.
	begun := `{"under_way":{"` + backup.KindCopyToCarry + `":"` + time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) + `"}}`
	if err := os.WriteFile(filepath.Join(s.DataDir, "backup_under_way.json"), []byte(begun), 0o600); err != nil {
		t.Fatal(err)
	}
	s.BackupService = nil
	w := ask("")
	if w.Code != http.StatusConflict {
		t.Fatalf("a copy that did not finish was begun again at once: %d", w.Code)
	}
	refused := theRefusal(t, w.Body)
	if refused.Code != backup.CodeABackupDidNotFinish || !strings.Contains(refused.Details, "not begun again before") {
		t.Fatalf("the refusal is %+v", refused)
	}
	if left := leftOfAnOwnersCopy(s.DataDir); len(left) > 0 {
		t.Fatalf("a refused copy wrote %v", left)
	}
	status, _ := s.backupService().Status()
	if len(status.DidNotFinish) != 1 || status.OwnersCopy == nil || status.OwnersCopy.LastFailure == "" {
		t.Fatalf("status: did not finish %+v, owners' copy %+v", status.DidNotFinish, status.OwnersCopy)
	}
	// A person's one try is made, and that it finished clears the record.
	if w := ask(byAPerson); w.Code != http.StatusOK {
		t.Fatalf("a person was refused their one try: %d %s", w.Code, w.Body)
	}
	if status, _ := s.backupService().Status(); len(status.DidNotFinish) != 0 {
		t.Fatalf("a copy that finished is still recorded: %+v", status.DidNotFinish)
	}
}

// A caller that keeps reading, and slower than the slowest line a copy is
// sent over, is given up on when the time for the whole is over: while it
// reads no other owner is given a copy, and the file keeps its room.
func TestAnOwnersCopyReadTooSlowlyIsGivenUpOn(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	someDataToCarry(t, s, 8<<20)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)

	whole := anOwnersCopyMayBeSentIn
	anOwnersCopyMayBeSentIn = func(int64) time.Duration { return 500 * time.Millisecond }
	t.Cleanup(func() { anOwnersCopyMayBeSentIn = whole })

	srv := httptest.NewServer(s.buildRouter())
	defer srv.Close()
	req := asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, "", seed, "", time.Time{})
	out, err := http.NewRequest("POST", srv.URL+ownersCopyRoute, nil)
	if err != nil {
		t.Fatal(err)
	}
	out.Header = req.Header.Clone()
	resp, err := srv.Client().Do(out)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the owner's copy was refused: %d", resp.StatusCode)
	}
	// Never still for longer than 20 ms, which is far inside the time one
	// piece may take, and far too slow for the whole.
	var got int64
	piece := make([]byte, 16<<10)
	began := time.Now()
	for {
		n, err := resp.Body.Read(piece)
		got += int64(n)
		if err != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
		if time.Since(began) > 30*time.Second {
			t.Fatal("a caller reading this slowly was never given up on")
		}
	}
	if got >= resp.ContentLength {
		t.Fatalf("all %d bytes arrived, so the limit on the whole was never reached", got)
	}
	deadline := time.Now().Add(15 * time.Second)
	for len(leftOfAnOwnersCopy(s.DataDir)) > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the copy's file is still there: %v", leftOfAnOwnersCopy(s.DataDir))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The route that writes a copy on this device says by the same code that it
// is not tried again yet, and says it as a refusal, not as a failure.
func TestACopyOnThisDeviceThatCannotBeMadeNowSaysWhyByCode(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	waits := `{"did_not_finish":{"` + backup.KindCopyOnThisDevice + `":{"kind":"` + backup.KindCopyOnThisDevice +
		`","times":1,"a_person_tried":true,"next_try_at":"` + time.Now().Add(9*time.Minute).UTC().Format(time.RFC3339) + `"}}}`
	if err := os.WriteFile(filepath.Join(s.DataDir, "backup_under_way.json"), []byte(waits), 0o600); err != nil {
		t.Fatal(err)
	}
	s.BackupService = nil
	w := httptest.NewRecorder()
	s.buildRouter().ServeHTTP(w, local("POST", "/api/backup/export", `{"dest_path":"kept.iab"}`))
	if w.Code != http.StatusConflict {
		t.Fatalf("the answer is %d %s", w.Code, w.Body)
	}
	if refused := theRefusal(t, w.Body); refused.Code != backup.CodeABackupDidNotFinish {
		t.Fatalf("the refusal is %+v", refused)
	}
}

// A copy owed on this device, whose kind is not tried again before a time,
// is next tried at that time and not at every comparison.
func TestACopyOwedOnThisDeviceWaitsUntilItsKindIsTriedAgain(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	if stands, err := s.backupService().HowTheCopyOnThisDeviceStands(); err != nil || !stands.IsOwed {
		t.Fatalf("the case is not one where a copy is owed: %+v %v", stands, err)
	}
	next := time.Now().Add(9 * time.Minute).UTC().Truncate(time.Second)
	waits := `{"did_not_finish":{"` + backup.KindCopyOnThisDevice + `":{"kind":"` + backup.KindCopyOnThisDevice +
		`","times":1,"next_try_at":"` + next.Format(time.RFC3339) + `"}}}`
	if err := os.WriteFile(filepath.Join(s.DataDir, "backup_under_way.json"), []byte(waits), 0o600); err != nil {
		t.Fatal(err)
	}
	s.BackupService = nil
	s.writeACopyIfTheOneHereIsBehind(nil)
	k := &s.copyKeeper
	k.mu.Lock()
	notBefore := k.notBefore
	k.mu.Unlock()
	if !notBefore.Equal(next) {
		t.Fatalf("the next try is not before %s, want %s", notBefore, next)
	}
	if kept, _ := filepath.Glob(filepath.Join(s.DataDir, "exports", "*.iab")); len(kept) != 0 {
		t.Fatalf("a copy was written all the same: %v", kept)
	}
}

// The route that makes an owner's copy has its own limit, longer than the
// one every answer of this server has: an answer written after the server's
// limit has passed, and inside the route's, still reaches whoever asked.
func TestAnOwnersCopyIsAnsweredAfterTheServersOwnLimitHasPassed(t *testing.T) {
	s := aRentedMachine(t, true, 7)
	aid, seed := anAuthorisedMachine(t, s, GradeEnrolled)
	// The answer here is a refusal, which is written at once when it is
	// reached: the last copy did not finish and is not tried again yet.
	waits := `{"did_not_finish":{"` + backup.KindCopyToCarry + `":{"kind":"` + backup.KindCopyToCarry +
		`","times":1,"a_person_tried":true,"next_try_at":"` + time.Now().Add(9*time.Minute).UTC().Format(time.RFC3339) + `"}}}`
	if err := os.WriteFile(filepath.Join(s.DataDir, "backup_under_way.json"), []byte(waits), 0o600); err != nil {
		t.Fatal(err)
	}
	s.BackupService = nil

	srv := httptest.NewUnstartedServer(s.buildRouter())
	srv.Config.WriteTimeout = 200 * time.Millisecond
	srv.Start()
	defer srv.Close()

	// The body arrives after the server's limit for writing has passed.
	const body = `{}`
	req := asThatMachineTo(t, rentedMachineAID(s), aid, "POST", ownersCopyRoute, body, seed, "", time.Time{})
	late, send := io.Pipe()
	out, err := http.NewRequest("POST", srv.URL+ownersCopyRoute, late)
	if err != nil {
		t.Fatal(err)
	}
	out.Header = req.Header.Clone()
	out.ContentLength = int64(len(body))
	go func() {
		time.Sleep(600 * time.Millisecond)
		io.Copy(send, strings.NewReader(body))
		send.Close()
	}()
	resp, err := srv.Client().Do(out)
	if err != nil {
		t.Fatalf("no answer reached whoever asked: %v", err)
	}
	defer resp.Body.Close()
	said, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusConflict || !strings.Contains(string(said), backup.CodeABackupDidNotFinish) {
		t.Fatalf("the answer was %d %q (%v), want the refusal by its code", resp.StatusCode, said, err)
	}
}
