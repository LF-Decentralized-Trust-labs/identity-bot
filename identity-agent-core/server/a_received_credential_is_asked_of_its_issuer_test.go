package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	keri "github.com/grapeid/keri-go"

	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
	"identity-agent-core/store"
)

// receiverWorld is Ann's Identity Agent, which holds the key log of a contact,
// and that contact: a real issuer with a real witness.
type receiverWorld struct {
	*registryWorld
	s        *CoreServer
	registry string
	asked    atomic.Int32 // how often the witness was asked for the issuer's registry log
	away     atomic.Bool  // the witness can't be reached
	now      time.Time
}

func newReceiverWorld(t *testing.T) *receiverWorld {
	t.Helper()
	w := &receiverWorld{registryWorld: newRegistryWorld(t), now: time.Now()}
	reg := w.inceptRegistry(true)
	w.registry = reg.RegistrySaid
	w.post(vcpB64(reg))
	w.s = agentWithDerivedIdentity(t)
	w.s.KeriDriver = keriengine.New()
	if err := w.s.DataStore.SaveContact(store.ContactRecord{AID: w.c.aid, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	w.annHoldsTheKeyLog()
	real, _ := url.Parse(w.base)
	forward := httputil.NewSingleHostReverseProxy(real)
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if w.away.Load() {
			http.Error(rw, "away", http.StatusServiceUnavailable)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/witness/tel/") {
			w.asked.Add(1)
		}
		forward.ServeHTTP(rw, r)
	}))
	t.Cleanup(front.Close)
	pointTheBootstrapPoolAt(t, w.bob.witnessKey, front.URL)
	return w
}

// annHoldsTheKeyLog keeps the issuer's key log, as far as it goes now, for Ann.
func (w *receiverWorld) annHoldsTheKeyLog() {
	w.t.Helper()
	if err := w.s.DataStore.SaveContactKEL(storeRecord(w.c.aid, w.kel)); err != nil {
		w.t.Fatal(err)
	}
}

// onlyWhenAsked keeps the background from asking, so that a test says when.
func (w *receiverWorld) onlyWhenAsked() *receiverWorld {
	w.s.issuersAsked.mu.Lock()
	defer w.s.issuersAsked.mu.Unlock()
	w.s.issuersAsked.running = true
	return w
}

// issuedToAnn is a credential the issuer issues to Ann. Its issuance reaches the
// issuer's witness where published.
func (w *receiverWorld) issuedToAnn(published bool) (cred store.CredentialRecord, withdraw func(published bool)) {
	w.t.Helper()
	cred, iss := w.issuedAndNotPublished()
	w.anchor(iss.IxnRawBytesB64, published)
	if published {
		w.post(iss.IssRawBytesB64)
	}
	return cred, func(published bool) {
		w.t.Helper()
		rev := w.revoke(w.registry, iss, true)
		if published {
			w.post(rev.RevRawBytesB64)
		}
	}
}

// issuedAndNotPublished is a genuine credential whose issuance no witness has yet.
func (w *receiverWorld) issuedAndNotPublished() (store.CredentialRecord, *drivers.DriverIssueCredentialResponse) {
	w.t.Helper()
	iss, err := w.c.eng.IssueCredentialInRegistry(w.c.name, map[string]interface{}{"role": "engineer"}, w.schema, w.s.thisIdentityAgentsIdentifier(), nil, w.registry)
	if err != nil {
		w.t.Fatal(err)
	}
	return store.CredentialRecord{SAID: iss.AcdcSaid, AcdcJson: iss.AcdcJsonB64, SchemaSAID: w.schema}, iss
}

// madeUp is a credential that names the issuer, which never issued it.
func (w *receiverWorld) madeUp(registry string) store.CredentialRecord {
	w.t.Helper()
	raw, err := keri.BuildCredential(keri.CredentialInput{SchemaSAID: w.schema, Issuer: w.c.aid, Recipient: w.s.thisIdentityAgentsIdentifier(),
		Registry: registry, Data: json.RawMessage(`{"dt":"2026-01-01T00:00:00.000000+00:00","role":"director"}`)})
	if err != nil {
		w.t.Fatal(err)
	}
	cred, err := keri.VerifyCredential(raw)
	if err != nil {
		w.t.Fatal(err)
	}
	return store.CredentialRecord{SAID: cred.SAID, AcdcJson: base64.StdEncoding.EncodeToString(raw), SchemaSAID: w.schema}
}

func (w *receiverWorld) arrives(c store.CredentialRecord) {
	w.t.Helper()
	body, _ := json.Marshal(credentialDelivery{SAID: c.SAID, AcdcJSON: c.AcdcJson, SchemaSAID: c.SchemaSAID})
	if err := (credentialIssuance{}).Perform(w.s, InboundMessage{ToAID: w.s.thisIdentityAgentsIdentifier(), FromAID: w.c.aid, Body: body}); err != nil {
		w.t.Fatal(err)
	}
}

// after lets time go by and asks about what is due then.
func (w *receiverWorld) after(d time.Duration) {
	w.t.Helper()
	w.now = w.now.Add(d)
	if err := w.s.askTheIssuersOnce(context.Background(), telClient, w.now); err != nil {
		w.t.Fatal(err)
	}
}

// says is what the store's answer reads at the world's time.
func (w *receiverWorld) says(said string) string {
	w.t.Helper()
	answers, err := w.s.DataStore.IssuerAnswers()
	if err != nil {
		w.t.Fatal(err)
	}
	return issuerStatusOf(answers[said], w.now)
}

func (w *receiverWorld) wants(said, want string) {
	w.t.Helper()
	if got := w.says(said); got != want {
		w.t.Fatalf("it reads %q, want %q", got, want)
	}
}

// listed is the credential as the list gives it, or nil.
func (w *receiverWorld) listed(query, said string) map[string]any {
	w.t.Helper()
	rec := asksTheCore(w.s, http.MethodGet, "/api/credentials"+query, nil)
	var out struct {
		Credentials []map[string]any `json:"credentials"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		w.t.Fatalf("listing them: %d %s", rec.Code, rec.Body)
	}
	for _, c := range out.Credentials {
		if c["said"] == said {
			return c
		}
	}
	return nil
}

func (w *receiverWorld) accepts(said string) int {
	return asksTheCore(w.s, http.MethodPost, "/api/credentials/"+said+"/accept", nil).Code
}

// refusedEverywhere checks each place that would give the credential to somebody
// or call it valid, against whether it is to be refused there.
func (w *receiverWorld) refusedEverywhere(said string, refused bool) {
	w.t.Helper()
	if err := w.s.initLoginHandler(); err != nil {
		w.t.Fatal(err)
	}
	forSignIn := false
	for _, c := range w.s.loginHandler.HeldCredentials() {
		forSignIn = forSignIn || c.SAID == said
	}
	present := asksTheCore(w.s, http.MethodPost, "/api/credential/present",
		map[string]string{"acdc_said": said, "holder_aid": w.s.thisIdentityAgentsIdentifier()})
	public := asksTheCore(w.s, http.MethodGet, "/public/credential/"+said, nil)
	for place, given := range map[string]bool{
		"a sign-in":           forSignIn,
		"presenting it":       present.Code != http.StatusConflict,
		"its public address":  public.Code == http.StatusOK,
		"the list of valid":   w.listed("?status=valid", said) != nil,
		"accepting it, again": w.accepts(said) == http.StatusOK,
	} {
		if given == refused {
			w.t.Errorf("%s: given %v, want %v", place, given, !refused)
		}
	}
	if w.listed("", said) == nil {
		w.t.Error("it is gone from the person's own list")
	}
}

// The person is told without doing anything: the issuer is asked when the
// credential arrives.
func TestACredentialReadsCheckedSoonAfterItArrives(t *testing.T) {
	w := newReceiverWorld(t)
	cred, _ := w.issuedToAnn(true)
	w.arrives(cred)
	var c map[string]any
	for range 100 {
		if c = w.listed("", cred.SAID); c["issuer_status"] == issuerChecked {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if c["issuer_status"] != issuerChecked || c["issuer_checked_at"] == nil {
		t.Fatalf("it reads %v, checked at %v", c["issuer_status"], c["issuer_checked_at"])
	}
	w.refusedEverywhere(cred.SAID, false)
}

func TestACredentialItsIssuerNeverIssuedIsRefusedAfterADay(t *testing.T) {
	for name, inRegistry := range map[string]bool{"naming no registry": false, "naming the issuer's registry": true} {
		t.Run(name, func(t *testing.T) {
			w := newReceiverWorld(t).onlyWhenAsked()
			registry := ""
			if inRegistry {
				registry = w.registry
			}
			cred := w.madeUp(registry)
			w.arrives(cred)
			w.wants(cred.SAID, issuerNotAskedYet)
			w.after(0)
			w.wants(cred.SAID, issuerHasItNotYet)
			w.refusedEverywhere(cred.SAID, false)
			w.after(issuerHasADayToPublish - time.Hour)
			w.wants(cred.SAID, issuerHasItNotYet)
			w.after(issuerRetryMax)
			w.wants(cred.SAID, issuerNeverIssuedIt)
			w.refusedEverywhere(cred.SAID, true)
		})
	}
}

// One that nobody could be asked about is never refused, however long it takes.
func TestACredentialNobodyCouldBeAskedAboutStaysUsable(t *testing.T) {
	for name, prepare := range map[string]func(w *receiverWorld) (want string){
		"the witness is away": func(w *receiverWorld) string { w.away.Store(true); return issuerLogHasItNot },
		"no key log is held": func(w *receiverWorld) string {
			if _, err := recordDB(w.t, w.s).Exec(`DELETE FROM contact_kels`); err != nil {
				w.t.Fatal(err)
			}
			return issuerNoLogHeld
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newReceiverWorld(t).onlyWhenAsked()
			cred := w.madeUp(w.registry)
			want := prepare(w)
			w.arrives(cred)
			for range 4 {
				w.after(issuerAskedAgainAfter)
				w.wants(cred.SAID, want)
			}
			w.refusedEverywhere(cred.SAID, false)
		})
	}
}

// A witness can hold the check up, by saying that it holds the key log further
// than it shows, or by serving an event that log does not seal. The person is
// told that the key log held here does not have the credential, and one the
// issuer did issue reads differently.
func TestAWitnessThatHoldsTheCheckUpDoesNotHideAMadeUpCredential(t *testing.T) {
	for name, tc := range map[string]struct {
		answers func(w *receiverWorld) map[string]any
		genuine string
	}{
		"it claims a longer key log": {func(w *receiverWorld) map[string]any {
			return map[string]any{"aid": w.c.aid, "events": []string{}, "latest_kel_sn": 99, "anchored_sn": 99}
		}, issuerTooFewAnswered},
		"it serves an event the key log does not seal": {func(w *receiverWorld) map[string]any {
			loose, err := w.c.eng.IssueCredentialInRegistry(w.c.name, map[string]interface{}{"role": "x"}, w.schema, w.s.thisIdentityAgentsIdentifier(), nil, w.registry)
			if err != nil {
				w.t.Fatal(err)
			}
			raw, _ := base64.StdEncoding.DecodeString(loose.IssRawBytesB64)
			return map[string]any{"aid": w.c.aid, "events": []json.RawMessage{raw}, "latest_kel_sn": w.kelSN, "anchored_sn": w.kelSN}
		}, issuerDuplicity},
	} {
		t.Run(name, func(t *testing.T) {
			w := newReceiverWorld(t).onlyWhenAsked()
			genuine, _ := w.issuedToAnn(true)
			w.arrives(genuine)
			w.after(0)
			w.wants(genuine.SAID, issuerChecked)
			answer := tc.answers(w)
			srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if !strings.Contains(r.URL.Path, "/witness/tel/") {
					http.NotFound(rw, r)
					return
				}
				_ = json.NewEncoder(rw).Encode(answer)
			}))
			t.Cleanup(srv.Close)
			pointTheBootstrapPoolAt(t, w.bob.witnessKey, srv.URL)
			w.after(issuerAskedAgainAfter + issuerAnswerHolds)
			w.wants(genuine.SAID, tc.genuine)
			w.refusedEverywhere(genuine.SAID, false)
			madeUp := w.madeUp(w.registry)
			w.arrives(madeUp)
			w.after(0)
			w.wants(madeUp.SAID, issuerLogHasItNot)
		})
	}
}

// Whoever has no witnesses can't be asked about, now or later, and the person is
// told that and not that the check is still to come. The key log held here still
// tells one that was issued from one that was not.
func TestACredentialFromAnIssuerWithNoWitnessesSaysSo(t *testing.T) {
	for name, tc := range map[string]struct {
		how  howIssued
		want issuerLook
	}{
		"issued":       {issuedByTheIssuer, issuerLook{sealed: true, reason: issuerHasNoWitness}},
		"never issued": {forgedWithNoRegistry, issuerLook{unsafe: true, reason: issuerLogHasItNot}},
	} {
		t.Run(name, func(t *testing.T) {
			w := aGateWorldWhere(t, true, logHeldAsContact, tc.how)
			cred, err := readCredentialHere(w.acdc)
			if err != nil {
				t.Fatal(err)
			}
			look := w.s.lookAtTheIssuersRecords(context.Background(), telClient, store.CredentialRecord{SAID: cred.SAID, IssuerAID: w.issuer, AcdcJson: w.acdc})
			if look != tc.want {
				t.Fatalf("it reads %+v, want %+v", look, tc.want)
			}
		})
	}
}

// The issuer hands over the credential before its own witness has the issuance.
func TestAGenuineCredentialPublishedWithinADayIsNeverRefused(t *testing.T) {
	w := newReceiverWorld(t).onlyWhenAsked()
	cred, iss := w.issuedAndNotPublished()
	w.arrives(cred)
	w.after(0)
	w.wants(cred.SAID, issuerHasItNotYet)
	w.after(issuerRetryMax)
	w.wants(cred.SAID, issuerHasItNotYet)
	w.anchor(iss.IxnRawBytesB64, true)
	w.post(iss.IssRawBytesB64)
	w.after(issuerHasADayToPublish)
	w.wants(cred.SAID, issuerChecked)
	w.refusedEverywhere(cred.SAID, false)
}

// Its issuer was away for longer than a day. What ends the refusal is the issuer's
// key log, also where no witness ever holds the registry's event.
func TestAGenuineCredentialPublishedAfterADayIsUsableAgain(t *testing.T) {
	w := newReceiverWorld(t).onlyWhenAsked()
	cred, iss := w.issuedAndNotPublished()
	w.arrives(cred)
	w.after(0)
	w.after(issuerHasADayToPublish)
	w.wants(cred.SAID, issuerNeverIssuedIt)
	w.refusedEverywhere(cred.SAID, true)
	w.anchor(iss.IxnRawBytesB64, true)
	w.after(issuerAskedAgainAfter)
	w.wants(cred.SAID, issuerNoProof)
	w.refusedEverywhere(cred.SAID, false)
	w.post(iss.IssRawBytesB64)
	w.after(issuerRetryMax)
	w.wants(cred.SAID, issuerChecked)
}

// Taking one in by hand accepts it, so what refuses the one refuses the other.
func TestARefusedCredentialIsNotAcceptedByTakingItInByHand(t *testing.T) {
	w := newReceiverWorld(t).onlyWhenAsked()
	cred := w.madeUp(w.registry)
	w.arrives(cred)
	w.after(0)
	w.after(issuerHasADayToPublish)
	raw, _ := base64.StdEncoding.DecodeString(cred.AcdcJson)
	if rec := asksTheCore(w.s, http.MethodPost, "/api/credentials/receive", map[string]any{"acdc_json": string(raw)}); rec.Code != http.StatusConflict {
		t.Errorf("answered %d %s", rec.Code, rec.Body)
	}
	if got := w.listed("", cred.SAID)["status"]; got != store.CredentialPendingInbound {
		t.Errorf("its status is %v", got)
	}
}

func TestACredentialWithdrawnLaterStopsReadingChecked(t *testing.T) {
	for name, published := range map[string]bool{
		"the withdrawal is in the registry log":       true,
		"only the issuer's key log shows it was made": false,
	} {
		t.Run(name, func(t *testing.T) {
			w := newReceiverWorld(t).onlyWhenAsked()
			cred, withdraw := w.issuedToAnn(true)
			w.arrives(cred)
			w.after(0)
			w.wants(cred.SAID, issuerChecked)
			if code := w.accepts(cred.SAID); code != http.StatusOK {
				t.Fatalf("a checked credential was not accepted: %d", code)
			}
			withdraw(published)
			w.after(issuerAskedAgainAfter)
			w.wants(cred.SAID, issuerWithdrewIt)
			w.refusedEverywhere(cred.SAID, true)
		})
	}
}

// Checked is asked again once a day, and withdrawn never.
func TestTheWitnessesAreAskedOnceADay(t *testing.T) {
	w := newReceiverWorld(t).onlyWhenAsked()
	cred, withdraw := w.issuedToAnn(true)
	w.arrives(cred)
	w.after(0)
	each := w.asked.Load()
	if each == 0 {
		t.Fatal("the witness was not asked")
	}
	for range 23 {
		w.after(time.Hour)
	}
	if n := w.asked.Load(); n != each {
		t.Fatalf("the witness was asked %d times within a day, want %d", n, each)
	}
	withdraw(true)
	w.after(time.Hour)
	w.wants(cred.SAID, issuerWithdrewIt)
	n := w.asked.Load()
	w.after(30 * 24 * time.Hour)
	if w.asked.Load() != n {
		t.Fatal("the witness was asked again about a credential withdrawn for good")
	}
}

// An answer does not stand for ever where the witness can't be asked again.
func TestAnOldAnswerIsNoLongerCalledChecked(t *testing.T) {
	w := newReceiverWorld(t).onlyWhenAsked()
	cred, _ := w.issuedToAnn(true)
	w.arrives(cred)
	w.after(0)
	w.away.Store(true)
	w.after(issuerAskedAgainAfter)
	w.wants(cred.SAID, issuerChecked)
	w.after(issuerAnswerHolds)
	w.wants(cred.SAID, issuerTooFewAnswered)
	answered := store.IssuerAnswer{Answer: store.IssuerAnswerIssued, AnsweredAt: w.now.UTC().Format(time.RFC3339)}
	if says := issuerStatusOf(answered, w.now.Add(issuerAnswerHolds+time.Minute)); says != issuerAnswerIsOld {
		t.Fatalf("one not asked about since reads %q", says)
	}
	w.refusedEverywhere(cred.SAID, false)
	w.away.Store(false)
	w.after(issuerRetryMax)
	w.wants(cred.SAID, issuerChecked)
}
