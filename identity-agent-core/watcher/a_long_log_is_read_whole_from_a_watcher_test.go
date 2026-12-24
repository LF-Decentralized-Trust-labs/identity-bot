package watcher

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/internal/boundedread"
)

// A watcher's copy of a key log is read under the limit for a key log: one
// of 1,500 signed events is read whole, and verifies.
func TestALogOfManyEventsIsReadWholeFromAWatcher(t *testing.T) {
	by, err := keri.GenerateSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := by.PublicKey()
	next, _ := keri.NextDigest(pub)
	raw, err := keri.BuildInception(keri.InceptionInput{Keys: []string{pub}, NextDigests: []string{next}})
	if err != nil {
		t.Fatal(err)
	}
	const seal = `{"i":"EJ2aXvcTDyXQU8SyHoYjLn1zWIv0rnkxCgFGYOkT5KXS","s":"0","d":"EJ2aXvcTDyXQU8SyHoYjLn1zWIv0rnkxCgFGYOkT5KXS"}`
	const n = 1500
	var aid string
	var kel []map[string]interface{}
	for sn := 0; sn < n; sn++ {
		ev, err := keri.ParseEvent(raw)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := by.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		sig, _ := keri.MatterQB64(keri.CodeEd25519Sig, signed)
		rec := map[string]interface{}{}
		_ = json.Unmarshal(raw, &rec)
		rec["raw_bytes_b64"], rec["cesr_signature"], rec["cesr_signatures"] = base64.StdEncoding.EncodeToString(raw), sig, []string{sig}
		rec["witness_receipts"] = []map[string]string{{"witness": pub, "cesr_signature": sig}}
		kel = append(kel, rec)
		aid = ev.Identifier
		if raw, err = keri.BuildInteraction(keri.InteractionInput{Prefix: aid, PriorSAID: ev.SAID, SN: sn + 1,
			Data: []json.RawMessage{json.RawMessage(seal)}}); err != nil {
			t.Fatal(err)
		}
	}
	body, _ := json.Marshal(map[string]interface{}{"aid": aid, "kel": kel, "conflicting": []string{}, "count": n})
	if int64(len(body)) <= boundedread.Document {
		t.Fatalf("the log is served in %d bytes, no more than any other answer may be, so this shows nothing", len(body))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	c := &L2Client{HTTPClient: srv.Client()}

	got, err := c.FetchLog(t.Context(), srv.URL+"/public/kel-digest", aid)
	if err != nil {
		t.Fatalf("the log was not read: %v", err)
	}
	if v, err := keri.ValidateSignedKEL(got.Messages); err != nil || v.Events != n {
		t.Fatalf("the log as read does not verify whole: %v", err)
	}

	// The watcher's digest answer does not grow with the log, and keeps the
	// limit for any other answer.
	body = []byte(`{"pad":"` + strings.Repeat("a", int(boundedread.Document)) + `"}`)
	if _, _, err := c.QueryDigest(t.Context(), srv.URL, aid, 0); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Fatalf("a digest answer over the limit for it: %v", err)
	}
}

// A key log may take longer to arrive than the watcher's other answers may,
// while it keeps arriving. One that stops is given up in the time of any other.
func TestAWatchersLogMayArriveSlowly(t *testing.T) {
	var stops atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, part := range []string{`{"kel":[]`, `,"con`, `flicting"`, `:[]}`} {
			_, _ = w.Write([]byte(part))
			w.(http.Flusher).Flush()
			if stops.Load() {
				<-r.Context().Done()
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}))
	defer srv.Close()
	c := &L2Client{HTTPClient: &http.Client{Timeout: 600 * time.Millisecond}}
	if _, err := c.FetchLog(t.Context(), srv.URL+"/public/kel-digest", "E1"); err != nil {
		t.Fatalf("a log that arrives slowly was not read: %v", err)
	}
	if _, _, err := c.QueryDigest(t.Context(), srv.URL, "E1", 0); err == nil {
		t.Fatal("a digest was waited for past the time for it")
	}
	stops.Store(true)
	if _, err := c.FetchLog(t.Context(), srv.URL+"/public/kel-digest", "E1"); !errors.Is(err, boundedread.ErrStoppedArriving) {
		t.Fatalf("a log that stops arriving: %v", err)
	}
}
