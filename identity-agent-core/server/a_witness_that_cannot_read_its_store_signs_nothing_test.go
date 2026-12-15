package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"identity-agent-core/witness"
)

// unreadableStore is a witness store whose reads fail: the key logs it holds
// and the configuration it keeps (which identities are witnessed as whose
// delegates) cannot be read.
type unreadableStore struct{ witness.Store }

var errStoreUnreadable = errors.New("the disk could not be read")

func (unreadableStore) GetKelEvents(string) ([]witness.KelEvent, error) {
	return nil, errStoreUnreadable
}

func (unreadableStore) GetConfig(string) (string, error) { return "", errStoreUnreadable }

// A witness that cannot read its store cannot say what it holds. A read of a
// key log that presents the log's inception, the identity's own signed read
// among them (SignRead presents it), is refused with 503, and nothing signed
// is handed out: no tip, no key state notice, no log. A signed "nothing held"
// to the identity itself, for a log the witness holds, would be a false
// statement under its key. A read with no proof that could be right is
// answered as a stranger's (witness.MayRead), unless, as here, the setting of
// which identities are witnessed as whose delegates cannot be read either:
// then a signed read from another party is refused with 503 too, for every
// log alike.
func TestAWitnessThatCannotReadItsStoreSignsNothing(t *testing.T) {
	svc, key, srv, peer := aRoutedWitness(t)
	aid, _, raw, sig, by := signedInceptionBy(t, key)
	peer.willWitnessFor(t, aid)
	body, _ := json.Marshal(map[string]any{
		"aid": aid, "event_b64": base64.StdEncoding.EncodeToString(raw),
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

	svc.Store = unreadableStore{svc.Store}

	byInception := func(req *http.Request) {
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(raw))
	}
	signedByTheIdentity := func(req *http.Request) {
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		req.Header.Set(witness.HeaderReader, aid)
		req.Header.Set(witness.HeaderReadStamp, stamp)
		req.Header.Set(witness.HeaderReadSignature,
			sign(t, by, []byte(witness.ReadStatement(aid, req.URL.Host, witness.ReadTarget(req.URL.RequestURI()), stamp))))
		// The log's inception, as SignRead presents it with a read of the
		// reader's own log: a signature alone, whose reader's key cannot be
		// read, is answered as a stranger's.
		req.Header.Set(witness.HeaderInception, base64.RawURLEncoding.EncodeToString(raw))
	}
	signedByAnother := func(req *http.Request) {
		// Not the identity: whether it is the identity's delegator is read
		// from the store, which cannot be read.
		req.Header.Set(witness.HeaderReader, "EsomebodyElseAltogetherxxxxxxxxxxxxxxxxxxxx")
		req.Header.Set(witness.HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
		req.Header.Set(witness.HeaderReadSignature, "0Bnotchecked")
	}

	for proof, prove := range map[string]func(*http.Request){
		"the inception": byInception, "the identity's signature": signedByTheIdentity,
		"another party's signature": signedByAnother,
	} {
		for _, path := range []string{
			"/api/witness/kel/" + aid,
			"/api/witness/kel/" + aid + "/tip?nonce=n",
			"/api/witness/ksn/" + aid,
			"/api/witness/kel/" + aid + "/event/0",
			"/api/witness/tel/" + aid,
		} {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
			req.Header.Set("Origin", "https://page.example")
			prove(req)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("a read with %s of %s, from a store that cannot be read: %d %s, want 503",
					proof, path, res.StatusCode, b)
			}
			if strings.Contains(string(b), key) || strings.Contains(string(b), `"signature"`) {
				t.Errorf("a read with %s of %s was answered with something signed: %s", proof, path, b)
			}
			if strings.Contains(string(b), errStoreUnreadable.Error()) {
				t.Errorf("a read with %s of %s was told why the store failed: %s", proof, path, b)
			}
		}
	}

	// A stranger presents no proof, so nothing is read for it: it is answered
	// as it always is, as for a log not held, whether the store can be read or
	// not.
	if status, _ := get(t, srv.URL+"/api/witness/kel/"+aid); status != http.StatusNotFound {
		t.Errorf("a stranger's read of the log: %d, want the answer for a log not held", status)
	}
	status, tipBody := get(t, srv.URL+"/api/witness/kel/"+aid+"/tip?nonce=n")
	var tip witness.TipAnswer
	if status != http.StatusOK || json.Unmarshal([]byte(tipBody), &tip) != nil || tip.SN != -1 {
		t.Errorf("a stranger's tip: %d %s, want the signed answer for a log not held", status, tipBody)
	}
}
