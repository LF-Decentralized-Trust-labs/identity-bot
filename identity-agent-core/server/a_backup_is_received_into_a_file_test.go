package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"identity-agent-core/backup"
	destination "identity-agent-core/backup/remote"
)

const theSender = "EKfriend000000000000000000000000000000000001"

// aMachineThatHolds is an Identity Agent with the offer given, and what it
// keeps for theSender.
func aMachineThatHolds(t *testing.T, offer backup.Offer) (http.Handler, func() []string) {
	t.Helper()
	s := newAuthTestServer(t)
	if err := s.backupService().ChangeConfig(func(c *backup.Config) error { c.Offer = offer; return nil }); err != nil {
		t.Fatal(err)
	}
	return s.buildRouter(), func() []string {
		entries, _ := os.ReadDir(filepath.Join(s.DataDir, "backup_receive", theSender))
		var names []string
		for _, e := range entries {
			names = append(names, filepath.Join(s.DataDir, "backup_receive", theSender, e.Name()))
		}
		return names
	}
}

var holdsForAnybody = backup.Offer{Accepting: true, AcceptingNewIdentities: true, ReserveBytes: 1024}

// letters is n of the letter A, which is base64 for zeros.
type letters struct{ n int64 }

func (l *letters) Read(p []byte) (int, error) {
	if l.n == 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	for i := range p {
		p[i] = 'A'
	}
	l.n -= int64(len(p))
	return len(p), nil
}

func push(router http.Handler, body io.Reader, length int64) *httptest.ResponseRecorder {
	req := remote("POST", "/api/backup/receive", "")
	req.Body, req.ContentLength = io.NopCloser(body), length
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// Anybody can send a backup here. One of 256 MB costs little memory, whether
// this machine refuses it or keeps it.
func TestAStrangersBackupCostsNoMemory(t *testing.T) {
	const size = 256 << 20
	for _, c := range []struct {
		name  string
		offer backup.Offer
		code  int
		kept  int
	}{
		{"one that holds nothing for anybody", backup.Offer{}, http.StatusConflict, 0},
		{"one that holds archives", holdsForAnybody, http.StatusOK, 1},
	} {
		router, kept := aMachineThatHolds(t, c.offer)
		sent := &letters{size}
		body := io.MultiReader(strings.NewReader(`{"protocol_version":1,"identity_aid":"`+theSender+`","archive_b64":"`),
			sent, strings.NewReader(fmt.Sprintf(`","archive_size":%d,"sent_at":"now"}`, size/4*3)))
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		w := push(router, body, size)
		runtime.ReadMemStats(&after)
		if w.Code != c.code || len(kept()) != c.kept {
			t.Errorf("%s: %d %s, and keeps %v", c.name, w.Code, w.Body, kept())
		}
		if used := after.TotalAlloc - before.TotalAlloc; used > 16<<20 {
			t.Errorf("%s: allocated %d MB for it", c.name, used>>20)
		}
		// A sender whose connection closes while it sends does not learn why.
		if sent.n != 0 {
			t.Errorf("%s: answered with %d bytes still being sent", c.name, sent.n)
		}
		for _, path := range kept() {
			if fi, err := os.Stat(path); err != nil || fi.Size() != size/4*3 {
				t.Errorf("%s: the archive kept is not whole: %v %v", c.name, fi, err)
			}
		}
	}
}

// A backup that ends early, or is not what it says, is refused and leaves
// nothing, not even a file under another name.
func TestABackupCutShortLeavesNothing(t *testing.T) {
	archive := base64.StdEncoding.EncodeToString([]byte("a friend's backup"))
	who := `"identity_aid":"` + theSender + `"`
	whole := `{"protocol_version":1,` + who + `,"archive_b64":"` + archive + `","archive_size":17,"sent_at":"now"}`
	for name, body := range map[string]string{
		"nothing":                    ``,
		"cut in the archive":         whole[:strings.Index(whole, archive)+8],
		"cut after the archive":      whole[:strings.Index(whole, `,"archive_size"`)],
		"cut before its last brace":  whole[:len(whole)-1],
		"something after its end":    whole + `{}`,
		"another length":             strings.Replace(whole, ":17", ":18", 1),
		"a line break in it":         strings.Replace(whole, archive, archive[:8]+"\n"+archive[8:], 1),
		"a quote after a line break": strings.Replace(whole, archive, "\n\""+archive, 1),
		"padding in the middle":      `{` + who + `,"archive_b64":"` + strings.Repeat("A", 1020) + "AAA=" + archive + `"}`,
		"another length before it":   `{"archive_size":99,` + who + `,"archive_b64":"` + archive + `"}`,
		"its length twice after it":  `{` + who + `,"archive_b64":"` + archive + `","archive_size":17,"archive_size":17}`,
		"not base64":                 strings.Replace(whole, archive, "a b!", 1),
		"the archive before the who": `{"archive_b64":"` + archive + `",` + who + `}`,
		"nobody named":               `{"archive_b64":"` + archive + `"}`,
		"two senders":                `{` + who + `,` + who + `,"archive_b64":"` + archive + `"}`,
		"a second sender after it":   `{` + who + `,"archive_b64":"` + archive + `",` + who + `}`,
		"no archive":                 `{` + who + `}`,
		"an archive that is no text": `{` + who + `,"archive_b64":7}`,
		"no object":                  `["archive_b64"]`,
		"too much before it":         `{"x":"` + strings.Repeat("x", 80<<10) + `",` + who + `,"archive_b64":"` + archive + `"}`,
		"too much after it":          `{` + who + `,"archive_b64":"` + archive + `","x":"` + strings.Repeat("x", 80<<10) + `"}`,
	} {
		router, kept := aMachineThatHolds(t, holdsForAnybody)
		if w := push(router, strings.NewReader(body), int64(len(body))); w.Code != http.StatusBadRequest || len(kept()) != 0 {
			t.Errorf("%s: %d %s, and keeps %v", name, w.Code, w.Body, kept())
		}
	}
	for name, body := range map[string]string{
		"as it is sent":         whole,
		"with room between":     "{ " + who + " ,\n \"archive_b64\" : \"" + archive + "\" }\n",
		"with no length":        `{` + who + `,"archive_b64":"` + archive + `","archive_size":0}`,
		"with an unknown field": `{"later":{"a":[1]},` + who + `,"archive_b64":"` + archive + `","more":null}`,
	} {
		router, kept := aMachineThatHolds(t, holdsForAnybody)
		w := push(router, strings.NewReader(body), int64(len(body)))
		var receipt backup.PushResponse
		_ = json.Unmarshal(w.Body.Bytes(), &receipt)
		if !receipt.Received || len(kept()) != 1 {
			t.Errorf("%s: %d %s, and keeps %v", name, w.Code, w.Body, kept())
			continue
		}
		if got, _ := os.ReadFile(kept()[0]); string(got) != "a friend's backup" {
			t.Errorf("%s: kept %q", name, got)
		}
	}
}

// Over a real connection the sender is told why it was refused, and what an
// Identity Agent sends arrives as it was.
func TestASenderHearsWhyItsBackupWasRefused(t *testing.T) {
	archive := strings.Repeat("a friend's backup ", 1<<20)
	router, _ := aMachineThatHolds(t, backup.Offer{})
	refuses := httptest.NewServer(router)
	defer refuses.Close()
	err := backup.NewPairedPusher().Push(refuses.URL, theSender, destination.InMemory([]byte(archive)))
	if err == nil || !strings.Contains(err.Error(), "does not hold archives for other identities") {
		t.Errorf("the sender heard %v", err)
	}
	router, kept := aMachineThatHolds(t, holdsForAnybody)
	holds := httptest.NewServer(router)
	defer holds.Close()
	if err := backup.NewPairedPusher().Push(holds.URL, theSender, destination.InMemory([]byte(archive))); err != nil || len(kept()) != 1 {
		t.Fatalf("%v, and keeps %v", err, kept())
	}
	if got, _ := os.ReadFile(kept()[0]); string(got) != archive {
		t.Errorf("what is kept is not what was sent: %d bytes of %d", len(got), len(archive))
	}
}
