package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/enrolsecret"
	"identity-agent-core/login"

	"github.com/go-chi/chi/v5"
	keri "github.com/grapeid/keri-go"
)

// Answering an employee invite proves control of the identifier it names, and
// an invite only ever adds somebody new.
//
// These run through the route a running core mounts, with real key logs and
// real signatures checked by the real KERI engine.

// anEmployerInviting is an organisation whose roster this core keeps, with an
// employee invite for each token, for any number of people.
func anEmployerInviting(t *testing.T, tokens ...string) (*CoreServer, http.Handler) {
	t.Helper()
	s, _ := anOrganisationAnchoring(t, "EOWNER")
	for _, tok := range tokens {
		if err := s.assetHandler.Store.CreateEmployeeInvite(asset.EmployeeInvite{
			Token: tok, Role: "Engineer", SiteAID: "ESITE"}); err != nil {
			t.Fatal(err)
		}
	}
	r := chi.NewRouter()
	r.Route("/api", func(r chi.Router) { s.mountEmployeeRoutes(r) })
	return s, r
}

func answerAt(t *testing.T, r http.Handler, token string, body map[string]interface{}) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodPost,
		"/api/employees/invites/"+token+"/redeem", bytes.NewReader(b)))
	return rec
}

func timesUsed(t *testing.T, s *CoreServer, token string) int {
	t.Helper()
	inv, ok := s.assetHandler.Store.GetEmployeeInvite(token)
	if !ok {
		t.Fatalf("the invite %s is gone", token)
	}
	return inv.UseCount
}

// Whoever holds an invite's code and names somebody else's identifier is
// refused, adds nobody, and does not use the invite up.
func TestAnInviteAnsweredInSomebodyElsesNameIsRefused(t *testing.T) {
	s, r := anEmployerInviting(t, "tok")
	mia := aPairwiseIdentityFrom(t, 41)
	rec := answerAt(t, r, "tok", map[string]interface{}{"pairwise_aid": mia.aid, "name": "Not Mia"})
	if rec.Code != http.StatusForbidden {
		t.Errorf("an answer that proves nothing was answered %d %s", rec.Code, rec.Body)
	}
	if row, ok := s.assetHandler.Store.GetEmployee(mia.aid); ok {
		t.Errorf("an answer that proves nothing put its identifier on the roster: %+v", row)
	}
	if n := timesUsed(t, s, "tok"); n != 0 {
		t.Errorf("a refused answer used the invite %d times", n)
	}
}

// A member's row stays as it is, whatever an answer to an invite names.
func TestAnInviteChangesNoMembersRow(t *testing.T) {
	for _, status := range []string{"active", "pending", "revoked"} {
		s, r := anEmployerInviting(t, "tok")
		mia := aPairwiseIdentityFrom(t, 41)
		if err := s.assetHandler.Store.UpsertEmployee(asset.Employee{PairwiseAID: mia.aid, Name: "Mia Chen",
			Role: "Super Admin", Status: status, InviteToken: enrolsecret.Digest("earlier"), IsSigner: true, VouchSig: "sig"}); err != nil {
			t.Fatal(err)
		}
		before, _ := s.assetHandler.Store.GetEmployee(mia.aid)
		answerAt(t, r, "tok", map[string]interface{}{"pairwise_aid": mia.aid, "name": "Not Mia"})
		if after, _ := s.assetHandler.Store.GetEmployee(mia.aid); after != before {
			t.Errorf("an answer to an invite changed a member who is %s:\n%+v\n%+v", status, before, after)
		}
	}
}

// anAnswerBy is what id's device sends to answer the invite tok from the
// organisation orgAID, signed at the given time by signer. An honest device
// signs as itself, now.
func anAnswerBy(t *testing.T, tok, orgAID string, id aPairwiseIdentity, signer []byte, at time.Time) map[string]interface{} {
	t.Helper()
	b := EmployeeRedeemRequest{PairwiseAID: id.aid, Name: "Mia Chen", OOBI: "https://mia.example/oobi/" + id.aid,
		SignedAt: at.UTC().Format(time.RFC3339), KeyLog: id.kel}
	sig, err := login.SignString(string(EmployeeRedeemSigningInput(tok, orgAID, b)), signer)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{"pairwise_aid": b.PairwiseAID, "name": b.Name, "oobi": b.OOBI,
		"signed_at": b.SignedAt, "key_log": b.KeyLog, "signature": sig}
}

// Somebody who proves the identifier is added, waiting, with what they signed
// and the invite's role, and one use of the invite is counted. Asked again,
// because the first answer was lost, they are told they are waiting, and
// nothing more is used, also at an invite for one person.
func TestWhoeverHoldsTheIdentifierIsAddedAndWaits(t *testing.T) {
	s, r := anEmployerInviting(t, "tok")
	if err := s.assetHandler.Store.CreateEmployeeInvite(asset.EmployeeInvite{Token: "one", Role: "Engineer", MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	for i, tok := range []string{"tok", "one"} {
		mia := aPairwiseIdentityFrom(t, byte(41+i))
		var first asset.Employee
		for try := 0; try < 2; try++ {
			rec := answerAt(t, r, tok, anAnswerBy(t, tok, "EORG", mia, mia.seed, time.Now()))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"pending"`) {
				t.Fatalf("%s, try %d: a proven answer was answered %d %s", tok, try, rec.Code, rec.Body)
			}
			row, _ := s.assetHandler.Store.GetEmployee(mia.aid)
			if row.Status != "pending" || row.Role != "Engineer" || row.Name != "Mia Chen" ||
				row.OOBI != "https://mia.example/oobi/"+mia.aid || row.InviteToken != enrolsecret.Digest(tok) {
				t.Fatalf("%s: the roster has %+v", tok, row)
			}
			if try == 0 {
				first = row
			} else if row != first {
				t.Errorf("%s: asking again changed the row:\n%+v\n%+v", tok, first, row)
			}
			if n := timesUsed(t, s, tok); n != 1 {
				t.Errorf("%s: used %d times after try %d", tok, n, try)
			}
		}
	}
	other := aPairwiseIdentityFrom(t, 45)
	if rec := answerAt(t, r, "one", anAnswerBy(t, "one", "EORG", other, other.seed, time.Now())); rec.Code != http.StatusBadRequest {
		t.Errorf("an invite for one person was used by a second: %d %s", rec.Code, rec.Body)
	}
}

// A proof holds for one invite, one organisation, one identifier, what it says
// of the person and a short time, and only by the key in force.
func TestAnAnswerThatProvesSomethingElseIsRefused(t *testing.T) {
	s, r := anEmployerInviting(t, "tok", "other")
	if err := s.assetHandler.Store.CreateEmployeeInvite(asset.EmployeeInvite{
		Token: "own", Role: "Super Admin", IsSigner: true, SiteAID: "EORG"}); err != nil {
		t.Fatal(err)
	}
	mia, mallory := aPairwiseIdentityFrom(t, 41), aPairwiseIdentityFrom(t, 42)
	now := time.Now()
	honest := func() map[string]interface{} { return anAnswerBy(t, "tok", "EORG", mia, mia.seed, now) }
	with := func(k string, v interface{}) map[string]interface{} { b := honest(); b[k] = v; return b }
	long := make([]map[string]interface{}, login.MaxKeyLogEvents+1)
	for i := range long {
		long[i] = mia.kel[0]
	}
	for name, c := range map[string]struct {
		body map[string]interface{}
		code int
		says string
	}{
		"made for another invite":         {anAnswerBy(t, "other", "EORG", mia, mia.seed, now), 403, ""},
		"made for another organisation":   {anAnswerBy(t, "tok", "EANOTHER", mia, mia.seed, now), 403, ""},
		"signed by another key":           {anAnswerBy(t, "tok", "EORG", mia, mallory.seed, now), 403, ""},
		"with another identifier's log":   {with("key_log", mallory.kel), 403, ""},
		"with a log that cannot be read":  {with("key_log", []map[string]interface{}{{"raw_bytes_b64": "!", "cesr_signature": "!"}}), 403, ""},
		"with a log longer than is taken": {with("key_log", long), 403, ""},
		"with a log and no signature":     {with("signature", ""), 403, ""},
		"with a signature and no log":     {with("key_log", nil), 403, ""},
		"in another name than was signed": {with("name", "Mallory"), 403, ""},
		"at another address than signed":  {with("oobi", "https://mallory.example"), 403, ""},
		"signed too long ago":             {anAnswerBy(t, "tok", "EORG", mia, mia.seed, now.Add(-EmployeeRedeemSkew-time.Minute)), 403, "check the clock"},
		"signed in the future":            {anAnswerBy(t, "tok", "EORG", mia, mia.seed, now.Add(EmployeeRedeemSkew+time.Minute)), 403, "check the clock"},
		"with its time moved to now": {func() map[string]interface{} {
			b := anAnswerBy(t, "tok", "EORG", mia, mia.seed, now.Add(-time.Hour))
			b["signed_at"] = now.UTC().Format(time.RFC3339)
			return b
		}(), 403, ""},
		"with no time":                   {with("signed_at", ""), 403, ""},
		"as an earlier version sends it": {map[string]interface{}{"pairwise_aid": mia.aid, "name": "Mia Chen", "photo": "x"}, 403, "update it on that device"},
		"naming nobody":                  {with("pairwise_aid", ""), 400, ""},
	} {
		rec := answerAt(t, r, "tok", c.body)
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.says) {
			t.Errorf("an answer %s was answered %d %s", name, rec.Code, rec.Body)
		}
		// A person's device shows at most this much of a refusal.
		if rec.Body.Len() > 300 && c.says != "" {
			t.Errorf("an answer %s is refused in %d bytes, more than a device shows", name, rec.Body.Len())
		}
	}
	// An invite to own the organisation is not one to be employed by it.
	if rec := answerAt(t, r, "own", anAnswerBy(t, "own", "EORG", mia, mia.seed, now)); rec.Code != http.StatusBadRequest {
		t.Errorf("an invite to own was answered as an employee's: %d %s", rec.Code, rec.Body)
	}
	if n := len(s.assetHandler.Store.ListEmployees()); n != 0 {
		t.Errorf("refused answers put %d people on the roster", n)
	}
	for _, tok := range []string{"tok", "other", "own"} {
		if n := timesUsed(t, s, tok); n != 0 {
			t.Errorf("refused answers used the invite %s %d times", tok, n)
		}
	}
	// None of it stands in the way of the person themselves.
	if rec := answerAt(t, r, "tok", honest()); rec.Code != http.StatusOK {
		t.Errorf("the honest answer was then refused: %d %s", rec.Code, rec.Body)
	}
	// Where no key log can be checked, nothing is said about the answer.
	s.KeriDriver = nil
	if rec := answerAt(t, r, "tok", anAnswerBy(t, "tok", "EORG", mallory, mallory.seed, now)); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("an answer nothing could check was answered %d %s", rec.Code, rec.Body)
	}
}

// Somebody on the roster who proves who they are is told how they stand, and
// their row and the invite stay as they are: an invite brings nobody back.
func TestAMemberWhoAnswersAnInviteIsToldAndNotChanged(t *testing.T) {
	for status, code := range map[string]int{"active": http.StatusConflict, "revoked": http.StatusConflict, "pending": http.StatusOK} {
		s, r := anEmployerInviting(t, "tok")
		mia := aPairwiseIdentityFrom(t, 41)
		if err := s.assetHandler.Store.UpsertEmployee(asset.Employee{PairwiseAID: mia.aid, Name: "Mia", Role: "Manager", Status: status}); err != nil {
			t.Fatal(err)
		}
		before, _ := s.assetHandler.Store.GetEmployee(mia.aid)
		if rec := answerAt(t, r, "tok", anAnswerBy(t, "tok", "EORG", mia, mia.seed, time.Now())); rec.Code != code {
			t.Errorf("a member who is %s was answered %d %s", status, rec.Code, rec.Body)
		}
		if after, _ := s.assetHandler.Store.GetEmployee(mia.aid); after != before {
			t.Errorf("a member who is %s was changed:\n%+v\n%+v", status, before, after)
		}
		if n := timesUsed(t, s, "tok"); n != 0 {
			t.Errorf("a member who is %s used the invite %d times", status, n)
		}
	}
}

// Answers sent at once add the person once and use the invite once.
func TestAnswersSentAtOnceAddOnePersonOnce(t *testing.T) {
	s, r := anEmployerInviting(t, "tok")
	mia := aPairwiseIdentityFrom(t, 41)
	body := anAnswerBy(t, "tok", "EORG", mia, mia.seed, time.Now())
	var wg sync.WaitGroup
	codes := make([]int, 8)
	for i := range codes {
		wg.Add(1)
		go func() { defer wg.Done(); codes[i] = answerAt(t, r, "tok", body).Code }()
	}
	wg.Wait()
	for i, c := range codes {
		if c != http.StatusOK {
			t.Errorf("answer %d was answered %d", i, c)
		}
	}
	if n := timesUsed(t, s, "tok"); n != 1 || len(s.assetHandler.Store.ListEmployees()) != 1 {
		t.Errorf("the invite counts %d uses, the roster %d people", n, len(s.assetHandler.Store.ListEmployees()))
	}
}

// A key the identifier has rotated away from answers nothing where a witness
// holds the rotation.
func TestARetiredKeyAnswersNoInviteWhereAWitnessHoldsTheRotation(t *testing.T) {
	wit := newStandInWitness(t)
	c := newRotatingControllerWitnessedBy(t, "mia", wit.key)
	rot := signedRotation(t, c)
	wit.held[c.aid] = []map[string]interface{}{inceptionRecordOf(c), rot}
	_, r := anEmployerInviting(t, "tok")
	answer := func(log []map[string]interface{}, by keri.Signer) *httptest.ResponseRecorder {
		b := EmployeeRedeemRequest{PairwiseAID: c.aid, SignedAt: time.Now().UTC().Format(time.RFC3339)}
		return answerAt(t, r, "tok", map[string]interface{}{"pairwise_aid": c.aid, "signed_at": b.SignedAt,
			"key_log": log, "signature": sign(t, by, EmployeeRedeemSigningInput("tok", "EORG", b))})
	}
	if rec := answer([]map[string]interface{}{inceptionRecordOf(c)}, c.signers[0]); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "not the whole history") {
		t.Fatalf("a retired key with a log cut short was not refused for it: %d %s", rec.Code, rec.Body)
	}
	if rec := answer([]map[string]interface{}{inceptionRecordOf(c), rot}, c.signers[1]); rec.Code != http.StatusOK {
		t.Fatalf("the whole log, signed by the key in force, was refused: %d %s", rec.Code, rec.Body)
	}
}

// A person's own device answers an organisation's own invite, both as a
// running core does it, and is added, waiting.
func TestADevicesOwnAnswerIsTakenByTheOrganisationThatInvited(t *testing.T) {
	org, _ := foundedWith(t, agentWithDerivedIdentity(t), nil, 0)
	place := anInvitingPlaceServing(t, org)
	st, err := asset.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	org.assetHandler = &asset.Handler{Store: st}
	if err := st.CreateEmployeeInvite(asset.EmployeeInvite{Token: "tok", Role: "Engineer", MaxUses: 1}); err != nil {
		t.Fatal(err)
	}
	routes := chi.NewRouter()
	routes.Route("/api", func(r chi.Router) { org.mountEmployeeRoutes(r) })
	place.takes = routes
	ask, err := org.SignEmploymentInvite(place.URL, EmploymentInvite{OrgName: "Acme Bakery", Role: "Engineer", InviteToken: "tok"})
	if err != nil {
		t.Fatal(err)
	}
	device := aPersonsDeviceThatReads(t, place)
	rec := scanAt("/api/scan/execute", map[string]any{"url": place.serves("ask", ask), "approved": true,
		"ask_digest": askDigest(ask)}, device.handleScanExecute)
	if rec.Code != http.StatusOK {
		t.Fatalf("the organisation refused the device's own answer: %d %s", rec.Code, rec.Body)
	}
	people := st.ListEmployees()
	if len(people) != 1 || people[0].Status != "pending" || people[0].Role != "Engineer" ||
		!strings.Contains(rec.Body.String(), people[0].PairwiseAID) {
		t.Fatalf("the person is not on the roster, waiting: %+v (%s)", people, rec.Body)
	}
}

// Everything an answer says is in what is signed: a field added to the request
// and left out of the text fails here.
func TestEverythingAnAnswerSaysIsSigned(t *testing.T) {
	plain := string(EmployeeRedeemSigningInput("tok", "EORG", EmployeeRedeemRequest{}))
	ty := reflect.TypeOf(EmployeeRedeemRequest{})
	for i := 0; i < ty.NumField(); i++ {
		if n := ty.Field(i).Name; n == "KeyLog" || n == "Signature" {
			continue // the proof itself
		}
		var b EmployeeRedeemRequest
		reflect.ValueOf(&b).Elem().Field(i).SetString("changed")
		if string(EmployeeRedeemSigningInput("tok", "EORG", b)) == plain {
			t.Errorf("%s is not in what is signed", ty.Field(i).Name)
		}
	}
}

// The bytes a device in another language signs.
func TestTheSignedAnswerIsPlainSortedJSON(t *testing.T) {
	got := string(EmployeeRedeemSigningInput("tok", "EORG", EmployeeRedeemRequest{PairwiseAID: "EMIA",
		Name: "Mia <Chen> & \"Co\"", OOBI: "https://mia.example/oobi?a=1&b=2", SignedAt: "2026-12-31T08:00:00Z"}))
	want := `{"invite_token":"tok","name":"Mia <Chen> & \"Co\"","oobi":"https://mia.example/oobi?a=1&b=2",` +
		`"org_aid":"EORG","pairwise_aid":"EMIA","role":"redeem_employee_invite","signed_at":"2026-12-31T08:00:00Z"}`
	if got != want {
		t.Errorf("signed text:\n%s\nwant\n%s", got, want)
	}
}
