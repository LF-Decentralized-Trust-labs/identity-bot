package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers/signedlog"
	"identity-agent-core/internal/boundedread"
	"identity-agent-core/recovery"
	"identity-agent-core/witness"
)

// How many witnesses must answer, and how many must hold a rotation, does not
// turn on how long a log is: a witness whose long copy is read counts as one
// that holds it, and one whose copy is not read counts as one that did not
// answer, never as one that holds nothing.

func TestAWitnessWithALongLogCountsLikeAnyOther(t *testing.T) {
	t.Setenv("IA_ALLOW_LOCAL_SITES", "1")
	// Starting a witness is most of what a case costs, so all share these. Each
	// case has an identity of its own.
	var peers []*peerAgent
	var keys []string
	for range 9 {
		p := startPeer(t, "witness")
		peers, keys = append(peers, p), append(keys, p.witnessKey)
	}
	t.Run("it is one answer", func(t *testing.T) { isOneAnswer(t, peers, keys) })
	t.Run("one other is silent", func(t *testing.T) { isTakenWithOneSilent(t, peers, keys) })
	t.Run("a copy not read is not an answer of nothing", func(t *testing.T) { isNotAnAnswerOfNothing(t, peers, keys) })
	t.Run("a rotation is counted by who holds it", func(t *testing.T) { isCountedByWhoHoldsIt(t, peers, keys) })
}

// statedThreshold is the witness threshold the identities here state over n
// witnesses, and answersOf how many of them must answer so that one of any
// threshold of them is among those.
func statedThreshold(n int) int { return n/2 + 1 }
func answersOf(n int) int       { return n - statedThreshold(n) + 1 }

// holdsAsGiven writes log into each witness's own store.
func holdsAsGiven(t *testing.T, log *signedlog.Log, peers ...*peerAgent) {
	t.Helper()
	for _, p := range peers {
		p.willWitnessFor(t, log.AID)
		for i, raw := range log.Raws {
			if err := p.svc.Store.StoreKelEvent(witness.KelEvent{SignerAID: log.AID, SequenceNum: i, EventJSON: string(raw),
				EventSAID: log.SAID(i), StoredAt: witness.NowRFC3339(), RawBytesB64: base64.StdEncoding.EncodeToString(raw),
				Signatures: []string{log.Sigs[i]}}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// readFrom is what a reader that holds log reads beyond it.
func readFrom(log *signedlog.Log) (*witnessedLog, error) {
	kept := log.Records()
	return (&CoreServer{}).readTheWitnessedLog(log.AID, kept, witnessThresholdOfRecords(kept), len(kept))
}

// aLongHistory is a log longer than any answer but a key log may be, and its
// founding alone, naming keys at the threshold statedThreshold gives. The limits
// count bytes, so its events are few and large.
func aLongHistory(t *testing.T, keys []string) (log, founding *signedlog.Log) {
	t.Helper()
	threshold := statedThreshold(len(keys))
	log = signedlog.InceptWith(t, signedlog.NewKeys(t, 3), keri.InceptionInput{Witnesses: keys, Toad: &threshold})
	founding = log.Fork()
	for log.Len() < 100 {
		log.Interact(strings.Repeat("work", 2000))
	}
	if b, _ := json.Marshal(log.Records()); int64(len(b)) <= boundedread.Document {
		t.Fatalf("the log is %d bytes, no more than any other answer may be, so this shows nothing", len(b))
	}
	return log, founding
}

// servesTooMuch passes everything on to p except its copy of a key log, in
// whose place it answers with more than is read.
func servesTooMuch(t *testing.T, p *peerAgent) string {
	t.Helper()
	behind, err := url.Parse(frontOf(t, p).url)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(behind)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/witness/kel/") {
			_, _ = w.Write([]byte(`{"pad":"` + strings.Repeat("a", int(boundedread.OOBI)) + `"}`))
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// neverAnswers takes a question and does not answer it.
func neverAnswers(t *testing.T) string {
	t.Helper()
	done := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-done:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(done) })
	return srv.URL
}

// listed points a reader at each of peers, but at instead where it names one.
func listed(t *testing.T, peers []*peerAgent, instead map[int]string) {
	t.Helper()
	at := map[*peerAgent]string{}
	for i, p := range peers {
		if at[p] = instead[i]; at[p] == "" {
			at[p] = frontOf(t, p).url
		}
	}
	pointThePoolAt(t, at)
}

// waitsAt is that err waits for witnesses with answered of needed.
func waitsAt(t *testing.T, err error, answered, needed int) string {
	t.Helper()
	var waits *recovery.ErrWaitingForWitnesses
	if !errors.As(err, &waits) {
		t.Fatalf("it does not wait for its witnesses: %v", err)
	}
	if waits.Answered != answered || waits.Needed != needed {
		t.Fatalf("%d of the %d needed are counted, want %d of %d: %v", waits.Answered, waits.Needed, answered, needed, err)
	}
	return waits.Reason
}

// One witness holds the long log and the others its founding. It is one of the
// answers needed, and what it holds is taken. With its copy not read it is
// none, and the reason is said.
func isOneAnswer(t *testing.T, all []*peerAgent, allKeys []string) {
	for _, n := range []int{1, 3, 9} {
		t.Run(fmt.Sprintf("%d witnesses", n), func(t *testing.T) {
			peers, keys := all[:n], allKeys[:n]
			long, founding := aLongHistory(t, keys)
			holdsAsGiven(t, long, peers[0])
			holdsAsGiven(t, founding, peers[1:]...)
			needed := answersOf(n)

			// As many are gone as may be: the one with the long log is needed.
			gone := map[int]string{}
			for i := needed; i < n; i++ {
				gone[i] = "http://127.0.0.1:1"
			}
			listed(t, peers, gone)
			if got, err := readFrom(founding); err != nil || len(got.beyond) != long.Len()-1 {
				t.Fatalf("with %d of %d answering the long log was not taken: %v", needed, n, err)
			}

			gone[0] = servesTooMuch(t, peers[0])
			listed(t, peers, gone)
			_, err := readFrom(founding)
			if why := waitsAt(t, err, needed-1, needed); !strings.Contains(why, "its copy was not read: ") {
				t.Fatalf("the reason is not said: %s", why)
			}
		})
	}
}

// The same with one witness that takes the question and never answers. The two
// readings wait for it at the same time.
func isTakenWithOneSilent(t *testing.T, all []*peerAgent, allKeys []string) {
	type reading struct {
		long, founding *signedlog.Log
		got            *witnessedLog
		err            error
	}
	silent := len(all) - 1
	var readings []*reading
	for _, n := range []int{3, 9} {
		long, founding := aLongHistory(t, append(slices.Clone(allKeys[:n-1]), allKeys[silent]))
		holdsAsGiven(t, long, all[0])
		holdsAsGiven(t, founding, all[1:n-1]...)
		readings = append(readings, &reading{long: long, founding: founding})
	}
	listed(t, all, map[int]string{silent: neverAnswers(t)})
	var wg sync.WaitGroup
	for _, r := range readings {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.got, r.err = readFrom(r.founding)
		}()
	}
	wg.Wait()
	for i, r := range readings {
		if r.err != nil || len(r.got.beyond) != r.long.Len()-1 {
			t.Errorf("reading %d: the long log was not taken: %v", i, r.err)
		}
	}
}

// Every other witness answers that it holds nothing, which for a founding is
// an answer. One that states it holds the log, and whose copy is not read, is
// not a further one of those: it keeps the founding from being taken for one
// nobody has yet.
func isNotAnAnswerOfNothing(t *testing.T, all []*peerAgent, allKeys []string) {
	for _, n := range []int{3, 9} {
		t.Run(fmt.Sprintf("%d witnesses", n), func(t *testing.T) {
			peers, keys := all[:n], allKeys[:n]
			listed(t, peers, nil)
			long, founding := aLongHistory(t, keys)
			for _, p := range peers {
				p.willWitnessFor(t, long.AID)
			}
			if got, err := readFrom(founding); err != nil || len(got.beyond) != 0 {
				t.Fatalf("a founding that no witness has yet was not taken, so this shows nothing: %v", err)
			}
			holdsAsGiven(t, long, peers[0])
			listed(t, peers, map[int]string{0: servesTooMuch(t, peers[0])})
			_, err := readFrom(founding)
			waitsAt(t, err, 0, answersOf(n))
		})
	}
}

// A rotation at the end of a long log needs as many of the witnesses named
// before it as at the end of a short one: just enough hold it and it is taken,
// and with the copy of one of them not read it waits, saying how many hold it.
func isCountedByWhoHoldsIt(t *testing.T, all []*peerAgent, allKeys []string) {
	for _, n := range []int{1, 3, 9} {
		t.Run(fmt.Sprintf("%d witnesses", n), func(t *testing.T) {
			peers, keys := all[:n], allKeys[:n]
			listed(t, peers, nil)
			long, founding := aLongHistory(t, keys)
			before, must := long.Fork(), statedThreshold(n)
			long.Rotate()
			holdsAsGiven(t, long, peers[:must]...)
			holdsAsGiven(t, before, peers[must:]...)
			if got, err := readFrom(founding); err != nil || len(got.beyond) != long.Len()-1 {
				t.Fatalf("a rotation %d of %d witnesses hold was not taken: %v", must, n, err)
			}
			if n == 1 {
				return // its one witness not read is the case of isOneAnswer
			}
			listed(t, peers, map[int]string{0: servesTooMuch(t, peers[0])})
			_, err := readFrom(founding)
			why := waitsAt(t, err, n-1, answersOf(n))
			if want := fmt.Sprintf("%d of the %d witnesses then in force hold, and %d must", must-1, n, must); !strings.Contains(why, want) {
				t.Fatalf("it does not say %q: %s", want, why)
			}
		})
	}
}
