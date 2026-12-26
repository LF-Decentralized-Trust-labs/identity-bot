package witness

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/internal/boundedread"
)

// longLog is a witnessed log of n events, each interaction anchoring one
// registry event, and every record in the form a witness serves it: the event's
// fields, its published bytes, its signatures and the witness's receipt.
func longLog(t *testing.T, n int) *witnessedLog {
	t.Helper()
	l := buildWitnessedLog(t, witnessesOf(1), 1, nil)
	const seal = `{"i":"EJ2aXvcTDyXQU8SyHoYjLn1zWIv0rnkxCgFGYOkT5KXS","s":"0","d":"EJ2aXvcTDyXQU8SyHoYjLn1zWIv0rnkxCgFGYOkT5KXS"}`
	for sn := len(l.records); sn < n; sn++ {
		raw, err := keri.BuildInteraction(keri.InteractionInput{Prefix: l.prefix, PriorSAID: l.saids[sn-1], SN: sn,
			Data: []json.RawMessage{json.RawMessage(seal)}})
		if err != nil {
			t.Fatal(err)
		}
		l.records = append(l.records, record(raw, signAt(t, l.key1, raw, keri.SamePlace(0))))
		l.saids = append(l.saids, parsed(t, raw).SAID)
	}
	key := l.w.keys[0]
	for i, rec := range l.records {
		raw := mustRawOf(rec)
		served := map[string]interface{}{}
		if err := json.Unmarshal(raw, &served); err != nil {
			t.Fatal(err)
		}
		sig, err := drivers.SignEventReceipt(raw, l.w.seeds[key], 0)
		if err != nil {
			t.Fatal(err)
		}
		served["raw_bytes_b64"], served["cesr_signature"] = rec["raw_bytes_b64"], rec["cesr_signature"]
		served["cesr_signatures"] = []interface{}{rec["cesr_signature"]}
		served["witness_receipts"] = []interface{}{map[string]interface{}{"witness": key, "cesr_signature": sig}}
		l.records[i] = served
	}
	return l
}

// A key log only grows, so it is read under the limit for a key log: a log
// of 1,500 events, larger than any other answer may be, is read whole from its
// witness and corroborated.
func TestALogOfManyEventsIsReadWholeFromItsWitness(t *testing.T) {
	l := longLog(t, 1500)
	if b, _ := json.Marshal(l.records); int64(len(b)) <= boundedread.Document {
		t.Fatalf("the log is served in %d bytes, no more than any other answer may be, so this shows nothing", len(b))
	}
	ws := l.witnessesHolding(t)

	got := ReadWitnessCopies(nil, registry(ws), l.prefix, l.records[:1], l.w.keys)[0]
	if got.Err != "" || len(got.Log) != len(l.records) {
		t.Fatalf("read %d of %d events (%s)", len(got.Log), len(l.records), got.Err)
	}
	if log, why := VerifySignedLog(l.prefix, got.Log); log == nil {
		t.Fatalf("the log as read does not verify: %s", why)
	}

	// The receipts come only from the witness's copy.
	var bare []map[string]interface{}
	for _, rec := range l.records {
		bare = append(bare, record(mustRawOf(rec), rec["cesr_signature"].(string)))
	}
	if c := Corroborate(nil, registry(ws), l.prefix, bare); !c.Corroborated() {
		t.Fatalf("the log its witness holds and receipted did not corroborate: %+v", c.Why)
	}
}

// Only the key log is read under the larger limit. A witness's other answers do
// not grow with an identity, and one larger than Document is refused.
func TestOnlyTheKeyLogIsReadUnderTheLargerLimit(t *testing.T) {
	size := boundedread.Document
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"kel":[],"pad":"` + strings.Repeat("a", int(size)) + `"}`))
	}))
	defer srv.Close()
	ctx := t.Context()
	if _, _, err := FetchReplica(ctx, srv.Client(), srv.URL, "E1", nil); err != nil {
		t.Errorf("a key log over the limit for other answers was refused: %v", err)
	}
	if _, err := FetchEvent(ctx, srv.Client(), srv.URL, "E1", 3, nil); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Errorf("one event over the limit for it: %v", err)
	}
	if _, err := FetchKeyState(ctx, srv.Client(), srv.URL, "B1", "E1", nil, time.Now()); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Errorf("a key state notice over the limit for it: %v", err)
	}
	size = boundedread.OOBI
	if _, _, err := FetchReplica(ctx, srv.Client(), srv.URL, "E1", nil); !errors.Is(err, boundedread.ErrTooLarge) {
		t.Errorf("a key log over its own limit: %v", err)
	}
}

// A key log may take longer to arrive than one request to a witness is given:
// it has all the time of the question it is part of.
func TestAKeyLogMayTakeAllTheTimeTheQuestionHas(t *testing.T) {
	srv := slowly(t, 4, 200*time.Millisecond)
	client := &http.Client{Timeout: 600 * time.Millisecond}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	if kel, _, err := FetchReplica(ctx, client, srv.URL, "E1", nil); err != nil || len(kel) != 4 {
		t.Fatalf("a key log that arrives slowly was not read whole: %d events, %v", len(kel), err)
	}
	short, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	if _, _, err := FetchReplica(short, client, srv.URL, "E1", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a key log was read past the time of the question: %v", err)
	}
}

// slowly serves a key log of n events, each arriving after pause.
func slowly(t *testing.T, n int, pause time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sep := `{"kel":[`
		for range n {
			_, _ = w.Write([]byte(sep + "{}"))
			w.(http.Flusher).Flush()
			sep = ","
			select {
			case <-time.After(pause):
			case <-r.Context().Done():
				return
			}
		}
		_, _ = w.Write([]byte("]}"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A witness that states another event than the one presented is asked for that
// event and for its log at once, so a log that does not arrive does not hide the
// event.
func TestALogThatDoesNotArriveDoesNotHideTheEventAWitnessShows(t *testing.T) {
	was := corroborationDeadline
	corroborationDeadline = 2 * time.Second
	t.Cleanup(func() { corroborationDeadline = was })
	l := buildWitnessedLog(t, witnessesOf(1), 1, []int{0})
	w := l.witnessesHolding(t)[0]
	pool := behind(t, w, func(_ http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/witness/kel/"+l.prefix) {
			return false
		}
		<-r.Context().Done()
		return true
	})
	if got := Corroborate(nil, pool, l.prefix, l.records[:2]); !got.Contradicted {
		t.Fatalf("a log without its newest event was not contradicted: %+v", got)
	}
}

// The one event is asked for beside the log and not before it: a witness whose
// event does not arrive still proves two histories by what it serves with its log.
func TestAnEventThatDoesNotArriveDoesNotHideTheSecondHistoryBesideTheLog(t *testing.T) {
	was := corroborationDeadline
	corroborationDeadline = 2 * time.Second
	t.Cleanup(func() { corroborationDeadline = was })
	l := buildWitnessedLog(t, witnessesOf(1), 1, []int{0})
	w := l.witnessesHolding(t)[0]
	rival := l.ixn(t, l.saids[1], l.key1, "rival")
	w.said = parsed(t, mustRawOf(rival)).SAID
	w.replica = []map[string]interface{}{l.records[0], l.records[1], rival}
	w.conflicting = []map[string]interface{}{rival}
	pool := behind(t, w, func(rw http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Path, "/event/") {
			return false
		}
		<-r.Context().Done()
		return true
	})
	if got := Corroborate(nil, pool, l.prefix, l.records); !got.Contradicted {
		t.Fatalf("a second history its witness kept was not told: %+v", got)
	}
}

// A copy that stops arriving, before it begins or part way, is given up in the
// time of one request and asked for again.
func TestACopyThatStopsArrivingIsAskedForAgain(t *testing.T) {
	was := corroborationDeadline
	corroborationDeadline = 5 * time.Second
	t.Cleanup(func() { corroborationDeadline = was })
	for name, begin := range map[string]string{"before it begins": "", "part way": `{"kel":[`} {
		t.Run(name, func(t *testing.T) {
			l := buildWitnessedLog(t, witnessesOf(1), 1, []int{0})
			w := l.witnessesHolding(t)[0]
			var asked atomic.Int32
			pool := behind(t, w, func(rw http.ResponseWriter, r *http.Request) bool {
				if !strings.HasSuffix(r.URL.Path, "/witness/kel/"+l.prefix) || asked.Add(1) > 1 {
					return false
				}
				if begin != "" {
					_, _ = rw.Write([]byte(begin))
					rw.(http.Flusher).Flush()
				}
				<-r.Context().Done()
				return true
			})
			client := &http.Client{Timeout: time.Second}
			got := ReadWitnessCopies(client, pool, l.prefix, l.records[:1], l.w.keys)[0]
			if len(got.Log) != len(l.records) || got.LogErr != "" {
				t.Fatalf("asked %d times, read %d of %d events (%s%s)", asked.Load(), len(got.Log), len(l.records), got.Err, got.LogErr)
			}
		})
	}
}

// Why a copy was not read is told with the answer.
func TestACopyOverTheLimitIsSaidToBe(t *testing.T) {
	for _, onlyAtTheRoot := range []bool{false, true} {
		l := buildWitnessedLog(t, witnessesOf(1), 1, []int{0})
		pool := behind(t, l.witnessesHolding(t)[0], func(rw http.ResponseWriter, r *http.Request) bool {
			if !strings.HasSuffix(r.URL.Path, "/witness/kel/"+l.prefix) {
				return false
			}
			if onlyAtTheRoot && strings.HasPrefix(r.URL.Path, "/api/") {
				http.NotFound(rw, r)
				return true
			}
			_, _ = rw.Write([]byte(`{"pad":"` + strings.Repeat("a", int(boundedread.OOBI)) + `"}`))
			return true
		})
		got := ReadWitnessCopies(nil, pool, l.prefix, l.records[:1], l.w.keys)[0]
		if got.Err != "" || len(got.Log) != 0 || !strings.Contains(got.LogErr, boundedread.ErrTooLarge.Error()) {
			t.Fatalf("served only at the root: %v; err %q, %d events, the copy: %q", onlyAtTheRoot, got.Err, len(got.Log), got.LogErr)
		}
	}
}

// behind is the pool naming w at an address where first answers, or, where it
// reports false, w does.
func behind(t *testing.T, w *aWitness, first func(http.ResponseWriter, *http.Request) bool) []BootstrapWitness {
	t.Helper()
	holds := w.srv.Config.Handler
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !first(rw, r) {
			holds.ServeHTTP(rw, r)
		}
	}))
	t.Cleanup(front.Close)
	return []BootstrapWitness{{AID: w.key, WitnessKey: w.key, URL: front.URL}}
}

// Looking for a second history among what a witness shows judges the log beside
// it once, however many events the witness shows: a validly signed one is found
// behind thousands that prove nothing.
func TestTheLogIsJudgedOnceForAllTheEventsAWitnessShows(t *testing.T) {
	l := longLog(t, 300)
	start := time.Now()
	if asSignedLog(l.records) == nil {
		t.Fatal("the log does not verify")
	}
	once := time.Since(start)
	shown := make([]map[string]interface{}, 5000)
	for i := range shown {
		shown[i] = map[string]interface{}{}
	}
	rival := l.ixn(t, l.saids[1], l.key1, "rival")
	shown = append(shown, rival)
	start = time.Now()
	got := SignedRival(l.records, shown)
	if took := time.Since(start); took > 200*once+2*time.Second {
		t.Errorf("took %v, where judging the log once takes %v", took, once)
	}
	if got == nil || got["raw_bytes_b64"] != rival["raw_bytes_b64"] {
		t.Fatal("the second history was not found")
	}
}
