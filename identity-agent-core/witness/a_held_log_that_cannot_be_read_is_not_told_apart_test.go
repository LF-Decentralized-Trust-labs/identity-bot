package witness

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/login"
)

// oneLogCannotBeRead is a witness store in which one held log's rows cannot
// be read, and everything else can.
type oneLogCannotBeRead struct {
	Store
	aid string
}

func (s oneLogCannotBeRead) GetKelEvents(aid string) ([]KelEvent, error) {
	if aid == s.aid {
		return nil, errors.New("a row of this log could not be read")
	}
	return s.Store.GetKelEvents(aid)
}

// A held log whose rows cannot be read answers a proof that could never pass
// exactly as a log not held does, so the answer does not tell anybody which
// logs this witness holds. Only a proof that may be the right one has the
// store read, and is answered "cannot say".
func TestAHeldLogThatCannotBeReadIsNotToldApartByABogusProof(t *testing.T) {
	d := newDelegation(t)
	d.approved(t) // the witness holds the organisation's log
	d.w.Store = oneLogCannotBeRead{Store: d.w.Store, aid: d.org}

	// A log this witness does not hold, with an identifier of the same kind.
	other, key, _ := signedEngine()
	otherKey, _ := key()
	otherNext, _ := key()
	notHeldIcp, err := other.CreateInceptionNamed(otherKey, otherNext, "elsewhere")
	if err != nil {
		t.Fatal(err)
	}
	notHeld := notHeldIcp.AID
	if notHeld == d.org {
		t.Fatal("the two identities are the same")
	}
	notHeldRaw, _ := base64.StdEncoding.DecodeString(notHeldIcp.RawBytesB64)
	heldRaw, _ := base64.StdEncoding.DecodeString(d.icpB64)

	// claiming is another identity's inception rewritten to name aid, which a
	// stranger who knows only the identifier can write. It does not digest to
	// aid.
	claiming := func(aid string) []byte {
		return bytes.ReplaceAll(notHeldRaw, []byte(notHeld), []byte(aid))
	}

	type proof func(req *http.Request, aid string)
	byInception := func(raw func(aid string) []byte) proof {
		return func(req *http.Request, aid string) {
			req.Header.Set(HeaderInception, base64.RawURLEncoding.EncodeToString(raw(aid)))
		}
	}
	signedAsItselfBadly := func(req *http.Request, aid string) {
		req.Header.Set(HeaderReader, aid)
		req.Header.Set(HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
		req.Header.Set(HeaderReadSignature, "0Bnotasignature")
	}
	// A signature anybody can write: well formed, over nothing. Only the key
	// it would be checked with, which is in the rows, could tell it is not
	// the reader's.
	wellFormed := func() string {
		b := make([]byte, 64)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		sig, err := keri.MatterQB64(keri.CodeEd25519Sig, b)
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}()
	signedAsItself := func(sig string, inception func(aid string) []byte) proof {
		return func(req *http.Request, aid string) {
			req.Header.Set(HeaderReader, aid)
			req.Header.Set(HeaderReadStamp, time.Now().UTC().Format(time.RFC3339Nano))
			req.Header.Set(HeaderReadSignature, sig)
			if inception != nil {
				req.Header.Set(HeaderInception, base64.RawURLEncoding.EncodeToString(inception(aid)))
			}
		}
	}
	// signedByTheOrganisation is the organisation's own read of its log,
	// signed with its key, presenting its inception or not.
	signedByTheOrganisation := func(withInception bool) proof {
		return func(req *http.Request, aid string) {
			stamp := time.Now().UTC().Format(time.RFC3339Nano)
			sig, err := login.SignString(ReadStatement(aid, req.Host, ReadTarget(req.URL.RequestURI()), stamp), d.orgSeed)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set(HeaderReader, aid)
			req.Header.Set(HeaderReadStamp, stamp)
			req.Header.Set(HeaderReadSignature, sig)
			if withInception {
				req.Header.Set(HeaderInception, base64.RawURLEncoding.EncodeToString(heldRaw))
			}
		}
	}
	ask := func(aid string, prove proof) (may bool, err error, mayPage bool, errPage error) {
		req := httptest.NewRequest("GET", "/witness/kel/"+aid+"/tip?nonce=n", nil)
		prove(req, aid)
		may, err = d.w.MayRead(aid, req)
		mayPage, errPage = d.w.MayReadFromAPage(aid, req)
		return
	}

	for name, prove := range map[string]proof{
		"an inception rewritten to name the log":                              byInception(claiming),
		"another log's inception":                                             byInception(func(string) []byte { return notHeldRaw }),
		"not an event":                                                        byInception(func(aid string) []byte { return []byte(`{"t":"icp","i":"` + aid + `"}`) }),
		"a signature that is no signature":                                    signedAsItselfBadly,
		"a well-formed signature that is nobody's":                            signedAsItself(wellFormed, nil),
		"a well-formed signature with an inception rewritten to name the log": signedAsItself(wellFormed, claiming),
		"the organisation's own signed read, presenting no inception":         signedByTheOrganisation(false),
	} {
		heldMay, heldErr, heldPage, heldPageErr := ask(d.org, prove)
		nhMay, nhErr, nhPage, nhPageErr := ask(notHeld, prove)
		if heldMay != nhMay || (heldErr == nil) != (nhErr == nil) {
			t.Errorf("%s: a held log that cannot be read answered %v %v, a log not held %v %v",
				name, heldMay, heldErr, nhMay, nhErr)
		}
		if heldPage != nhPage || (heldPageErr == nil) != (nhPageErr == nil) {
			t.Errorf("%s, from a page: a held log that cannot be read answered %v %v, a log not held %v %v",
				name, heldPage, heldPageErr, nhPage, nhPageErr)
		}
		if heldMay || heldErr != nil {
			t.Errorf("%s: answered %v %v, want answered as for a log not held", name, heldMay, heldErr)
		}
	}

	// The log's own inception may be the right proof, so the store is read,
	// and the answer is that the witness cannot say: never "may not read",
	// which would have it sign that it holds nothing.
	if may, err, page, pageErr := ask(d.org, byInception(func(string) []byte { return heldRaw })); may ||
		!errors.Is(err, ErrStoreUnreadable) || page || !errors.Is(pageErr, ErrStoreUnreadable) {
		t.Errorf("the log's own inception: %v %v, from a page %v %v, want unknown", may, err, page, pageErr)
	}
	// So may the organisation's own signed read, which presents the inception
	// as SignRead does.
	if may, err, _, _ := ask(d.org, signedByTheOrganisation(true)); may || !errors.Is(err, ErrStoreUnreadable) {
		t.Errorf("the organisation's own signed read with its inception: %v %v, want unknown", may, err)
	}

	// And where the log can be read, every real proof reads as ever, a signed
	// read with or without the reader's inception.
	d.w.Store = d.w.Store.(oneLogCannotBeRead).Store
	if may, err, page, pageErr := ask(d.org, byInception(func(string) []byte { return heldRaw })); !may || err != nil || !page || pageErr != nil {
		t.Errorf("the log's own inception, readable: %v %v, from a page %v %v, want may read", may, err, page, pageErr)
	}
	for _, with := range []bool{true, false} {
		if may, err, _, _ := ask(d.org, signedByTheOrganisation(with)); !may || err != nil {
			t.Errorf("the organisation's own signed read (its inception presented: %v), readable: %v %v, want may read", with, may, err)
		}
	}
}

// A signed read of the reader's own log presents the log's inception, so a
// witness that cannot read its rows says it cannot answer rather than
// answering as for a stranger. A read of any other log does not present the
// reader's inception: it names the reader's witnesses, and a witness asked for
// somebody else's log is not told those. An inception already presented is
// left as it is.
func TestASignedReadOfTheReadersOwnLogPresentsItsInception(t *testing.T) {
	reader, _ := testService(t)
	const own = "EtheReadersOwnIdentityxxxxxxxxxxxxxxxxxxxxxx"
	icp := []byte(`{"v":"KERI10JSON000000_","t":"icp","i":"` + own + `"}`)
	reader.OurAID = func() string { return own }
	reader.SignAsRequester = func(string) (string, error) { return "a signature", nil }
	reader.KeyLogOf = func(aid string) ([][]byte, error) {
		if aid == own {
			return [][]byte{icp}, nil
		}
		return nil, nil
	}
	for url, want := range map[string]bool{
		"http://w.test/witness/kel/" + own + "/tip?nonce=n":      true,
		"http://w.test/witness/kel/" + own + "/event/0":          true,
		"http://w.test/witness/kel/EsomebodyElsexxxxxxxxxxx/tip": false,
		"http://w.test/witness/ksn/" + own:                       false,
	} {
		req := httptest.NewRequest("GET", url, nil)
		reader.SignRead(req)
		if req.Header.Get(HeaderReader) != own {
			t.Fatalf("%s: the read was not signed", url)
		}
		got := req.Header.Get(HeaderInception)
		if got != "" != want {
			t.Errorf("%s: the reader's inception presented %v, want %v", url, got != "", want)
		}
		if want && got != base64.RawURLEncoding.EncodeToString(icp) {
			t.Errorf("%s: presented %q, not the reader's inception as kept", url, got)
		}
	}
	req := httptest.NewRequest("GET", "http://w.test/witness/kel/"+own+"/tip?nonce=n", nil)
	req.Header.Set(HeaderInception, "already-presented")
	reader.SignRead(req)
	if got := req.Header.Get(HeaderInception); got != "already-presented" {
		t.Errorf("an inception already presented was replaced with %q", got)
	}
}

// The delegator reading its delegate's log is checked by the delegator's key,
// read from the delegator's own rows. Where those cannot be read, the read is
// answered as a stranger's, as a well-formed signature that is nobody's is:
// for a log not held, which a witness's agreement is never counted from.
func TestADelegatorsReadWhoseRowsCannotBeReadIsAStrangersRead(t *testing.T) {
	d := newDelegation(t)
	d.approved(t)
	if _, err := d.send(d.delegate, d.dipB64, d.delegateSeed); err != nil {
		t.Fatal(err)
	}
	read := func() (bool, error) {
		req := httptest.NewRequest("GET", "/witness/kel/"+d.delegate+"/tip?nonce=n", nil)
		stamp := time.Now().UTC().Format(time.RFC3339Nano)
		sig, err := login.SignString(ReadStatement(d.org, req.Host, ReadTarget(req.URL.RequestURI()), stamp), d.orgSeed)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(HeaderReader, d.org)
		req.Header.Set(HeaderReadStamp, stamp)
		req.Header.Set(HeaderReadSignature, sig)
		return d.w.MayRead(d.delegate, req)
	}
	if may, err := read(); !may || err != nil {
		t.Fatalf("the delegator's read, readable: %v %v, want may read", may, err)
	}
	d.w.Store = oneLogCannotBeRead{Store: d.w.Store, aid: d.org}
	if may, err := read(); may || err != nil {
		t.Errorf("the delegator's read, its rows unreadable: %v %v, want a stranger's answer", may, err)
	}
}
