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
	"identity-agent-core/witness"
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

// A watcher's copy is taken within the bound a witness's is: as many signatures
// and rival events as one copy may have are read, and one more is not.
func TestAWatchersCopyIsReadWithinTheBoundForOne(t *testing.T) {
	most := int(boundedread.OOBI / 398) // the most a served copy may have of either
	digest := "E" + strings.Repeat("A", 43)
	wrong := strings.Repeat("A", 88) // an indexed signature nobody made
	// The signatures are spread over eight events: one cannot carry them all.
	signed := func(n int) map[string]interface{} {
		var kel []map[string]interface{}
		for sn, left := 1, n; left > 0; sn++ {
			raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: digest, PriorSAID: digest, SN: sn})
			if err != nil {
				t.Fatal(err)
			}
			here := min(left, most/8+1)
			left -= here
			kel = append(kel, map[string]interface{}{"raw_bytes_b64": base64.StdEncoding.EncodeToString(raw),
				"cesr_signatures": strings.Split(strings.Repeat(wrong+" ", here-1)+wrong, " ")})
		}
		return map[string]interface{}{"kel": kel}
	}
	tiny := func(n int) map[string]interface{} {
		return map[string]interface{}{"kel": signed(1)["kel"], "conflicting": make([]struct{}, n)}
	}
	for name, served := range map[string]func(int) map[string]interface{}{
		"many wrong signatures": signed, "many tiny records": tiny,
	} {
		t.Run(name, func(t *testing.T) {
			var body []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
			defer srv.Close()
			c := &L2Client{HTTPClient: srv.Client()}

			body, _ = json.Marshal(served(most))
			if got, err := c.FetchLog(t.Context(), srv.URL+"/public/kel-digest", digest); err != nil || len(got.Messages) == 0 {
				t.Fatalf("a copy at the bound was not read: %v", err)
			}
			body, _ = json.Marshal(served(most + 1))
			if _, err := c.FetchLog(t.Context(), srv.URL+"/public/kel-digest", digest); !errors.Is(err, witness.ErrTooMuchToCheck) {
				t.Fatalf("a copy with one more: %v", err)
			}
		})
	}
}
