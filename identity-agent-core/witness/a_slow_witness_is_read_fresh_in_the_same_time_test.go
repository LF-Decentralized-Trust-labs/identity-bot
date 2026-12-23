package witness

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"github.com/LF-Decentralized-Trust-labs/identity-bot/identity-agent-core/witnessproto"

	"identity-agent-core/login"
)

// A witness that takes a while over each answer is asked for its tip beside its
// copy, not after it, so it is read, and confirmed, within the time that its
// notice and its copy alone would take.
func TestASlowWitnessIsConfirmedInTheTimeItsCopyTakes(t *testing.T) {
	const each = 400 * time.Millisecond
	was := corroborationDeadline
	corroborationDeadline = 2*each + each*3/4 // two answers one after the other, and not three
	t.Cleanup(func() { corroborationDeadline = was })

	l := buildWitnessedLog(t, witnessesOf(1), 1, []int{0})
	key := l.w.keys[0]
	seed := l.w.seeds[key]
	tip, said := len(l.saids)-1, l.saids[len(l.saids)-1]
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/witness/loc/") || strings.HasPrefix(r.URL.Path, "/api/") {
			http.NotFound(rw, r)
			return
		}
		select {
		case <-time.After(each):
		case <-r.Context().Done():
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/witness/ksn/"):
			raw, err := buildNoticeOf(key, l.prefix, tip, said, time.Now())
			if err != nil {
				t.Error(err)
			}
			sig, _ := login.SignString(string(raw), seed)
			_ = json.NewEncoder(rw).Encode(witnessproto.SignedReply{RpyB64: base64.StdEncoding.EncodeToString(raw), WitnessAID: key, Signature: sig})
		case strings.HasSuffix(r.URL.Path, "/tip"):
			nonce := r.URL.Query().Get("nonce")
			sig, err := keri.MatterQB64(keri.CodeEd25519Sig,
				ed25519.Sign(ed25519.NewKeyFromSeed(seed), []byte(TipStatement(l.prefix, nonce, tip, said))))
			if err != nil {
				t.Error(err)
			}
			_ = json.NewEncoder(rw).Encode(TipAnswer{AID: l.prefix, Nonce: nonce, SN: tip, SAID: said, WitnessAID: key, Signature: sig})
		case strings.HasPrefix(r.URL.Path, "/witness/kel/"):
			_ = json.NewEncoder(rw).Encode(map[string]interface{}{"kel": l.records})
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(srv.Close)
	pool := []BootstrapWitness{{AID: key, WitnessKey: key, URL: srv.URL}}
	got := ReadWitnessCopies(nil, pool, l.prefix, l.records[:1], []string{key})
	if len(got) != 1 || got[0].Err != "" || !got[0].Fresh || len(got[0].Log) != len(l.records) {
		t.Fatalf("a slow witness was not read and confirmed in time: err %q, confirmed %v, %d events", got[0].Err, got[0].Fresh, len(got[0].Log))
	}
}

// Of several answers for one witness, one that holds something is taken before
// one that holds nothing, then one it confirmed, then the one that goes furthest.
func TestWhichAnswerForOneWitnessIsTaken(t *testing.T) {
	answer := func(sn int, fresh bool) oneWitnessAnswer {
		return oneWitnessAnswer{state: witnessproto.KeyState{SN: sn}, fresh: fresh}
	}
	inOrder := []oneWitnessAnswer{answer(3, true), answer(2, true), answer(5, false), answer(4, false), answer(-1, true), answer(-1, false)}
	for i, a := range inOrder {
		for j, b := range inOrder {
			if got := a.saysMoreThan(b); got != (i < j) {
				t.Errorf("answer %d before answer %d: %v", i, j, got)
			}
		}
	}
}
