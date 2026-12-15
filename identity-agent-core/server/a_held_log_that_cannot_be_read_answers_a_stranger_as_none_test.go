package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"identity-agent-core/witness"
)

// oneHeldLogUnreadable is a witness store in which one held log's rows cannot
// be read, and everything else can.
type oneHeldLogUnreadable struct {
	witness.Store
	aid string
}

func (s oneHeldLogUnreadable) GetKelEvents(aid string) ([]witness.KelEvent, error) {
	if aid == s.aid {
		return nil, errors.New("a row of this log could not be read")
	}
	return s.Store.GetKelEvents(aid)
}

// Through the real routes: a witness holding a log whose rows cannot be read
// answers a proof that could never pass exactly as it answers the same proof
// for a log it does not hold, so the answer does not show which logs it holds.
// The log's own inception is still answered 503, never signed for "nothing".
func TestAHeldLogThatCannotBeReadAnswersABogusProofAsALogNotHeld(t *testing.T) {
	svc, key, srv, peer := aRoutedWitness(t)
	held, _, heldRaw, sig, by := signedInceptionBy(t, key)
	peer.willWitnessFor(t, held)
	body, _ := json.Marshal(map[string]any{
		"aid": held, "event_b64": base64.StdEncoding.EncodeToString(heldRaw),
		"cesr_signatures": []string{sig},
	})
	res, err := http.Post(srv.URL+"/api/witness/event", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("the event was not taken: %d", res.StatusCode)
	}
	notHeld, _, notHeldRaw, _, _ := signedInceptionBy(t, key)
	svc.Store = oneHeldLogUnreadable{Store: svc.Store, aid: held}

	type proof func(req *http.Request, aid string)
	rewritten := func(req *http.Request, aid string) {
		raw := bytes.ReplaceAll(notHeldRaw, []byte(notHeld), []byte(aid))
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(raw))
	}
	notAnEvent := func(req *http.Request, aid string) {
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString([]byte(`{"t":"icp","i":"`+aid+`"}`)))
	}
	noSignature := func(req *http.Request, aid string) {
		req.Header.Set(witness.HeaderReader, aid)
		req.Header.Set(witness.HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
		req.Header.Set(witness.HeaderReadSignature, "0Bnotasignature")
	}
	// A signature anybody can write, which only the reader's key, kept in
	// the rows, could show is not the reader's.
	wellFormed := sign(t, by, []byte("not a read statement"))
	nobodysSignature := func(req *http.Request, aid string) {
		req.Header.Set(witness.HeaderReader, aid)
		req.Header.Set(witness.HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
		req.Header.Set(witness.HeaderReadSignature, wellFormed)
	}
	// The identity's own read, signed with its key and presenting nothing
	// else: while its rows cannot be read, its key is unknown, and it is
	// answered as a stranger is.
	signedAlone := func(req *http.Request, aid string) {
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		req.Header.Set(witness.HeaderReader, aid)
		req.Header.Set(witness.HeaderReadStamp, stamp)
		req.Header.Set(witness.HeaderReadSignature,
			sign(t, by, []byte(witness.ReadStatement(aid, req.URL.Host, witness.ReadTarget(req.URL.RequestURI()), stamp))))
	}
	ask := func(path string, prove proof, aid string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Origin", "https://page.example")
		prove(req, aid)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	for name, prove := range map[string]proof{
		"an inception rewritten to name the log":   rewritten,
		"not an event":                             notAnEvent,
		"a signature that is no signature":         noSignature,
		"a well-formed signature that is nobody's": nobodysSignature,
		"a signature alone":                        signedAlone,
	} {
		for _, tail := range []string{"", "/event/0"} {
			hs, hb := ask("/api/witness/kel/"+held+tail, prove, held)
			ns, nb := ask("/api/witness/kel/"+notHeld+tail, prove, notHeld)
			if hs != ns || hb != nb {
				t.Errorf("%s, kel%s: held and unreadable answered %d %q, not held %d %q", name, tail, hs, hb, ns, nb)
			}
		}
		// The tip and the key state notice are signed and name the
		// identifier, so the bodies differ; what they say must not.
		for _, route := range []string{"/api/witness/kel/%s/tip?nonce=n", "/api/witness/ksn/%s"} {
			hs, hb := ask(fmt.Sprintf(route, held), prove, held)
			ns, _ := ask(fmt.Sprintf(route, notHeld), prove, notHeld)
			if hs != ns || hs != http.StatusOK {
				t.Errorf("%s, %s: held and unreadable answered %d %s, not held %d", name, route, hs, hb, ns)
			}
			var tip witness.TipAnswer
			if strings.HasSuffix(route, "nonce=n") && (json.Unmarshal([]byte(hb), &tip) != nil || tip.SN != -1) {
				t.Errorf("%s: the tip of a held log that cannot be read is %s, want the answer for a log not held", name, hb)
			}
		}
	}

	// The log's own inception may be the right proof, alone or with the
	// identity's own signed read as SignRead sends it: the witness cannot say.
	byItsInception := func(req *http.Request, _ string) {
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(heldRaw))
	}
	signedByTheIdentity := func(req *http.Request, aid string) {
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		req.Header.Set(witness.HeaderReader, aid)
		req.Header.Set(witness.HeaderReadStamp, stamp)
		req.Header.Set(witness.HeaderReadSignature,
			sign(t, by, []byte(witness.ReadStatement(aid, req.URL.Host, witness.ReadTarget(req.URL.RequestURI()), stamp))))
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(heldRaw))
	}
	for name, prove := range map[string]proof{"its inception": byItsInception, "its own signed read": signedByTheIdentity} {
		for _, path := range []string{"/api/witness/kel/" + held, "/api/witness/kel/" + held + "/tip?nonce=n"} {
			if status, b := ask(path, prove, held); status != http.StatusServiceUnavailable {
				t.Errorf("%s, %s: %d %s, want 503", name, path, status, b)
			}
		}
	}
}
