package server

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"identity-agent-core/authprovider"
	"identity-agent-core/computerform"
)

// asksSaying is a request the machine signs, with its form beside it, served
// by the whole router.
func asksSaying(t *testing.T, s *CoreServer, aid string, seed []byte, form string) *httptest.ResponseRecorder {
	t.Helper()
	resetSeenSignatures(t)
	req := asThatMachineTo(t, s.thisIdentityAgentsIdentifier(), aid, "GET", "/api/controllers", "", seed, "", time.Time{})
	if form != "" {
		req.Header.Set(headerControllerForm, form)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

// listedAs is the machine's row in the list the owner is shown.
func listedAs(t *testing.T, s *CoreServer, aid string) map[string]any {
	t.Helper()
	rec := httptest.NewRecorder()
	s.handleListControllers(rec, httptest.NewRequest("GET", "/api/controllers", nil))
	var out struct {
		Controllers []map[string]any `json:"controllers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%v: %s", err, rec.Body.String())
	}
	for _, g := range out.Controllers {
		if g["controller_aid"] == aid {
			return g
		}
	}
	return nil
}

func seenAt(t *testing.T, s *CoreServer, aid string) time.Time {
	t.Helper()
	said, _ := listedAs(t, s, aid)["last_seen_at"].(string)
	if said == "" {
		return time.Time{}
	}
	at, err := time.Parse(time.RFC3339, said)
	if err != nil {
		t.Fatal(err)
	}
	return at
}

func TestTheListSaysWhenAMachineWasLastSeen(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	if at := seenAt(t, s, w.ctlAID); !at.IsZero() {
		t.Fatalf("a machine that never asked was seen at %s", at)
	}
	before := time.Now().Add(-time.Second)
	if rec := asksSaying(t, s, w.ctlAID, w.ctlSeed, "laptop"); rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if at := seenAt(t, s, w.ctlAID); at.Before(before) || at.After(time.Now()) {
		t.Fatalf("seen at %s", at)
	}
	if form := listedAs(t, s, w.ctlAID)["form_said"]; form != "laptop" {
		t.Fatalf("its form is %v", form)
	}
}

// grantedLongAgo sets the machine's grant back, for times that lie in the past.
func grantedLongAgo(t *testing.T, w *controllerWorld) ControllerGrant {
	t.Helper()
	g, _, err := w.s.controllers().Get(w.ctlAID)
	if err != nil {
		t.Fatal(err)
	}
	g.GrantedAt = g.GrantedAt.Add(-24 * time.Hour)
	if err := w.s.controllers().Put(g); err != nil {
		t.Fatal(err)
	}
	return g
}

func TestATimeIsWrittenAtMostOnceAMinute(t *testing.T) {
	w := newControllerWorld(t)
	grantedLongAgo(t, w)
	c, start := w.s.controllers(), time.Now().Add(-time.Hour).Truncate(time.Second)
	for _, step := range []struct{ after, want time.Duration }{
		{0, 0}, {20 * time.Second, 0}, {59 * time.Second, 0},
		{60 * time.Second, 60 * time.Second}, {90 * time.Second, 60 * time.Second},
	} {
		c.Seen(w.ctlAID, "", start.Add(step.after))
		if at := seenAt(t, w.s, w.ctlAID); !at.Equal(start.Add(step.want)) {
			t.Errorf("after %s it is seen at %s, want %s", step.after, at, start.Add(step.want))
		}
	}
}

// Only a machine that proved itself and was let in was seen.
func TestARefusedRequestIsNotASight(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	wrong := make([]byte, ed25519.SeedSize)
	if rec := asksSaying(t, s, w.ctlAID, wrong, "laptop"); rec.Code == 200 {
		t.Fatal("somebody else was let in as the machine")
	}
	s.controllers().Seen("BNobodyGrantedThis", "laptop", time.Now())
	if _, err := os.Stat(s.controllers().seenPath()); !os.IsNotExist(err) {
		t.Fatalf("something was written: %v", err)
	}
}

// Whatever removes a machine, its time goes with it, and one granted again
// starts with none.
func TestARemovedMachinesTimeGoesWithIt(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	g, _, err := c.Get(w.ctlAID)
	if err != nil {
		t.Fatal(err)
	}
	for name, remove := range map[string]func() error{
		"by its owner":            func() error { return w.s.revokeController(w.ctlAID) },
		"by the end of its grant": func() error { return c.RevokeGrantedBy(g.CredentialSAID, w.ctlAID) },
		"where no row names a grant": func() error {
			none := g
			none.CredentialSAID = ""
			return errors.Join(c.Put(none), c.RevokeUngranted())
		},
		"as paired before there were grants": func() error {
			none := g
			none.CredentialSAID, none.CredentialPending = "", false
			return errors.Join(c.Put(none), c.RevokePairedBeforeGrants())
		},
	} {
		c.Seen(w.ctlAID, "laptop", time.Now())
		if seenAt(t, w.s, w.ctlAID).IsZero() {
			t.Fatal("it was not seen")
		}
		if err := remove(); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := c.Get(w.ctlAID); ok {
			t.Fatalf("not removed %s", name)
		}
		if b, _ := os.ReadFile(c.seenPath()); strings.Contains(string(b), w.ctlAID) {
			t.Fatalf("removed %s, still kept: %s", name, b)
		}
		// A request of it that was already on its way.
		c.Seen(w.ctlAID, "laptop", time.Now())
		if err := c.Put(g); err != nil {
			t.Fatal(err)
		}
		if row := listedAs(t, w.s, w.ctlAID); row["last_seen_at"] != nil || row["form_said"] != nil {
			t.Fatalf("removed %s and granted again, it is listed as %v", name, row)
		}
	}
}

// After the clock was set back, a time that lies ahead is not shown, and the
// next request is written over it at once.
func TestAClockSetBackShowsNobodyAsHere(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	c.Seen(w.ctlAID, "desktop", time.Now().Add(3*time.Hour))
	delete(seenTried, [2]string{c.dataDir, w.ctlAID}) // and started again since
	if at := seenAt(t, w.s, w.ctlAID); !at.IsZero() {
		t.Fatalf("seen at %s, which is still to come", at)
	}
	c.Seen(w.ctlAID, "", time.Now())
	if at := seenAt(t, w.s, w.ctlAID); at.IsZero() {
		t.Fatal("the next request was not recorded")
	}
	if form := listedAs(t, w.s, w.ctlAID)["form_said"]; form != "desktop" {
		t.Fatalf("a request that names no form took it away: %v", form)
	}
}

// What a machine says of its form changes neither whether it is let in nor
// what it is answered, and only the two forms are ever kept.
func TestNothingIsDecidedByTheFormAMachineSays(t *testing.T) {
	w := newControllerWorld(t)
	s := w.s
	grantedLongAgo(t, w)
	s.controllers().Seen(w.ctlAID, "", time.Now())
	said := []string{"", "laptop", "desktop", "server", "Laptop", "<script>", strings.Repeat("x", 4000)}
	var first string
	for _, form := range said {
		rec := asksSaying(t, s, w.ctlAID, w.ctlSeed, form)
		if first == "" {
			first = rec.Body.String()
		}
		if rec.Code != 200 || rec.Body.String() != first {
			t.Fatalf("saying %.20q it was answered %d %s", form, rec.Code, rec.Body.String())
		}
		if rec := asksSaying(t, s, w.ctlAID, make([]byte, ed25519.SeedSize), form); rec.Code == 200 {
			t.Fatalf("saying %.20q let somebody else in", form)
		}
	}
	for i, form := range said[3:] {
		s.controllers().Seen(w.ctlAID, form, time.Now().Add(time.Duration(i-10)*time.Hour))
		if got := listedAs(t, s, w.ctlAID)["form_said"]; got != nil {
			t.Fatalf("%.20q was kept as %v", form, got)
		}
		if b, err := os.ReadFile(s.controllers().seenPath()); err != nil || strings.Contains(string(b), "form_said") {
			t.Fatalf("%.20q was written down: %v %s", form, err, b)
		}
	}
	// One that is in the file all the same is not passed on.
	s.controllers().saveSeen(map[string]aSight{w.ctlAID: {At: time.Now(), FormSaid: "server"}})
	if row := listedAs(t, s, w.ctlAID); row["form_said"] != nil || row["last_seen_at"] == nil {
		t.Fatalf("listed as %v", row)
	}
}

// The form is outside the signature, so no other file of this package may read
// it: one that did could decide by it.
func TestNoOtherFileReadsTheFormAMachineSays(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	reads := regexp.MustCompile(`headerControllerForm|X-IA-Controller-Form|FormSaid|form_said|\.loadSeen\(`)
	found := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !reads.Match(b) {
			continue
		}
		found++
		if f != "when_a_controller_was_last_seen.go" {
			t.Errorf("%s reads it", f)
		}
	}
	if found == 0 {
		t.Fatal("nothing reads it, so this test looks for the wrong words")
	}
}

// A display that cannot be written keeps nobody out, and is not tried again
// with every request. One that holds something else is written again.
func TestAMachineIsLetInWhereItsTimeCannotBeKept(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	path := c.seenPath()
	// A folder in its place can be neither read nor written over.
	if err := os.MkdirAll(filepath.Join(path, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	for i := 0; i < 5; i++ {
		if rec := asksSaying(t, w.s, w.ctlAID, w.ctlSeed, "laptop"); rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
	}
	if n := strings.Count(said.String(), "last seen could not be "); n != 1 {
		t.Fatalf("tried %d times within a minute", n)
	}
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	for i, broken := range []string{"not JSON", "null", `["x"]`} {
		if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		c.Seen(w.ctlAID, "laptop", time.Now().Add(time.Duration(i+1)*2*time.Minute))
		if seen, err := c.loadSeen(); err != nil || len(seen) != 1 {
			t.Fatalf("after %q nothing is recorded any more", broken)
		}
	}
}

// While a time is being written, which can take long, machines are let in and
// taken away as ever.
func TestNobodyWaitsForATimeToBeWritten(t *testing.T) {
	w := newControllerWorld(t)
	seenLock.Lock() // somebody is writing
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		w.s.router.ServeHTTP(rec, asThatMachineTo(t, w.s.thisIdentityAgentsIdentifier(), w.ctlAID, "GET", "/api/controllers", "", w.ctlSeed, "", time.Time{}))
		done <- rec.Code
	}()
	select {
	case code := <-done:
		if code != 200 {
			t.Errorf("answered %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Error("the request waits for it")
	}
	go func() { _ = w.s.revokeController(w.ctlAID); done <- 0 }()
	gone := false
	for i := 0; i < 200 && !gone; i++ {
		_, in, _ := w.s.controllers().Get(w.ctlAID)
		gone = !in
		time.Sleep(10 * time.Millisecond)
	}
	if !gone {
		t.Error("the machine stays in until it is written")
	}
	seenLock.Unlock()
	<-done
}

// What stayed of a machine whose removal could not be written there is not
// shown for the same machine granted again.
func TestATimeFromBeforeTheGrantIsNotShown(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	g := grantedLongAgo(t, w)
	c.Seen(w.ctlAID, "laptop", time.Now().Add(-time.Hour))
	if seenAt(t, w.s, w.ctlAID).IsZero() {
		t.Fatal("it was not seen")
	}
	g.GrantedAt = time.Now()
	if err := c.Put(g); err != nil {
		t.Fatal(err)
	}
	if row := listedAs(t, w.s, w.ctlAID); row["last_seen_at"] != nil || row["form_said"] != nil {
		t.Fatalf("listed as %v", row)
	}
	// Nor does what it said then come back with its next request.
	delete(seenTried, [2]string{c.dataDir, w.ctlAID})
	c.Seen(w.ctlAID, "", time.Now())
	if row := listedAs(t, w.s, w.ctlAID); row["last_seen_at"] == nil || row["form_said"] != nil {
		t.Fatalf("seen again, listed as %v", row)
	}
}

// A file that cannot be read for a moment is not written over, which would lose
// the time of the machine nobody uses any more.
func TestATimeThatCannotBeReadIsNotLost(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	g := grantedLongAgo(t, w)
	other := g
	other.ControllerAID = "BNobodyUsesThisOne"
	if err := c.Put(other); err != nil {
		t.Fatal(err)
	}
	c.Seen(other.ControllerAID, "", time.Now().Add(-time.Hour))
	kept := c.seenPath() + ".kept"
	if err := os.Rename(c.seenPath(), kept); err != nil {
		t.Fatal(err)
	}
	// A folder in its place is there and cannot be read, on every system.
	if err := os.Mkdir(c.seenPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := c.loadSeen(); err == nil {
		t.Fatal("it is taken for no times")
	}
	c.Seen(w.ctlAID, "", time.Now())
	if at, ok := seenTried[[2]string{c.dataDir, w.ctlAID}]; !ok || at.IsZero() {
		t.Fatal("it is tried again with every request")
	}
	if err := os.Remove(c.seenPath()); err != nil {
		t.Fatalf("something was written: %v", err)
	}
	if err := os.Rename(kept, c.seenPath()); err != nil {
		t.Fatal(err)
	}
	delete(seenTried, [2]string{c.dataDir, w.ctlAID})
	c.Seen(w.ctlAID, "", time.Now())
	for _, aid := range []string{w.ctlAID, other.ControllerAID} {
		if seenAt(t, w.s, aid).IsZero() {
			t.Fatalf("the time of %s was lost", aid)
		}
	}
}

// Machines approved while the clock was ahead do not make each other write with
// every request.
func TestAnApprovalThatLiesAheadIsNotWrittenAllTheTime(t *testing.T) {
	w := newControllerWorld(t)
	c := w.s.controllers()
	g := grantedLongAgo(t, w)
	g.GrantedAt = time.Now().Add(time.Hour)
	other := g
	other.ControllerAID = "BAlsoAhead"
	for _, g := range []ControllerGrant{g, other} {
		if err := c.Put(g); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	c.Seen(g.ControllerAID, "", now)
	c.Seen(other.ControllerAID, "", now)
	if err := os.Remove(c.seenPath()); err != nil {
		t.Fatal(err)
	}
	c.Seen(g.ControllerAID, "", now.Add(time.Second))
	if _, err := os.Stat(c.seenPath()); err == nil {
		t.Fatal("written again within the minute")
	}
}

// Another machine's request may be recorded while the list is being made.
func TestASightOfThisMomentIsShown(t *testing.T) {
	now := time.Now()
	g := ControllerGrant{ControllerAID: "B", GrantedAt: now.Add(-time.Hour)}
	for ahead, want := range map[time.Duration]bool{time.Millisecond: true, time.Minute: false} {
		row := map[string]any{}
		addWhenSeen(row, g, map[string]aSight{"B": {At: now.Add(ahead)}}, now)
		if _, shown := row["last_seen_at"]; shown != want {
			t.Errorf("%s ahead: shown is %v", ahead, shown)
		}
	}
}

func TestTheSignedAskingSaysWhatThisComputerIs(t *testing.T) {
	was := computerform.OfThisComputer
	defer func() { computerform.OfThisComputer = was }()
	computerform.OfThisComputer = func() string { return computerform.Laptop }
	if got := theSignedAsking("B", "0B", "t", "E", "", authprovider.Unmeasured(""))["form"]; got != "laptop" {
		t.Fatalf("it says %v", got)
	}
}
