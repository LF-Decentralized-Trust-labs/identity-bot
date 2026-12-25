package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"identity-agent-core/activitylog"
	"identity-agent-core/asset"
	"identity-agent-core/drivers"
	"identity-agent-core/drivers/driverfake"
	"identity-agent-core/permission"
	"identity-agent-core/store"
)

const (
	lifetimePath = "/api/assets/chat/sign-in-lifetime"
	thirtyDays   = `{"sign_in_lifetime_hours":720}`
)

// lifetimeKept is how many hours the utility app's record says.
func lifetimeKept(t *testing.T, s *CoreServer) int {
	t.Helper()
	a, ok, err := s.assetHandler.Store.GetAsset("chat")
	if err != nil || !ok {
		t.Fatalf("the utility app is not there: %v", err)
	}
	return a.SignInLifetimeHours
}

func answered(s *CoreServer, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, r)
	return w
}

func aWorldWithAUtilityApp(t *testing.T) *controllerWorld {
	t.Helper()
	w := newControllerWorld(t)
	if err := w.s.assetHandler.Store.UpsertAsset(asset.Asset{ID: "chat", DisplayName: "Chat", AssetType: "app"}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *controllerWorld) fromTheComputer(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	resetSeenSignatures(t)
	target, err := w.s.whoThisIdentityAgentIs()
	if err != nil {
		t.Fatal(err)
	}
	return asThatMachineTo(t, target, w.ctlAID, method, path, body, w.ctlSeed, "", time.Time{})
}

// Fails while the route is on the owner-only list, and without the record: an
// authorised computer sets how long a sign-in lasts, directly and through a
// relay, and the activity log it reads afterwards names that computer, the
// utility app, and the time before and after.
func TestAnAuthorisedComputerSetsHowLongASignInLasts(t *testing.T) {
	for name, relayed := range map[string]bool{"directly": false, "through a relay": true} {
		t.Run(name, func(t *testing.T) {
			w := aWorldWithAUtilityApp(t)
			r := w.fromTheComputer(t, http.MethodPut, lifetimePath, thirtyDays)
			if relayed {
				r.RemoteAddr = "127.0.0.1:51000"
				r.Header.Set("X-IA-Via-Ingress", "1")
			}
			if rec := answered(w.s, r); rec.Code != http.StatusOK {
				t.Fatalf("an authorised computer was answered %d: %s", rec.Code, rec.Body)
			}
			if got := lifetimeKept(t, w.s); got != 720 {
				t.Fatalf("%d hours are kept", got)
			}

			rec := answered(w.s, w.fromTheComputer(t, http.MethodGet, "/api/activity/invocations", ""))
			var log struct{ Events []activitylog.InvocationEvent }
			if err := json.Unmarshal(rec.Body.Bytes(), &log); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("the computer could not read the activity log: %d %v", rec.Code, err)
			}
			var said []activitylog.InvocationEvent
			for _, e := range log.Events {
				if e.CapabilityID == signInLifetimeChange {
					said = append(said, e)
				}
			}
			if len(said) != 2 || said[0].ResultStatus != "ok" || said[1].ResultStatus != "started" || said[0].IntentEventID != said[1].ID {
				t.Fatalf("a change is written before it is made and again once it is: %+v", said)
			}
			for _, e := range said {
				if e.CallerAID != w.ctlAID || e.CorrelationID != "chat" || e.TS == "" ||
					!strings.Contains(e.ArgsPreview, "from=12 hours") || !strings.Contains(e.ArgsPreview, "to=30 days") {
					t.Errorf("the record does not say which computer changed what: %+v", e)
				}
			}
		})
	}
}

// Fails without the owner being named for their own change: the owner's row
// names the owner, and the setting says no computer made it.
func TestTheOwnersOwnChangeIsRecordedAsTheOwners(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	if rec := answered(w.s, local(http.MethodPut, lifetimePath, thirtyDays)); rec.Code != http.StatusOK {
		t.Fatalf("the owner was answered %d: %s", rec.Code, rec.Body)
	}
	rows, err := w.s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: signInLifetimeChange})
	if err != nil || len(rows) != 2 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	owner := w.s.OwnerRootAID()
	if oa, err := w.s.ownerAuthority(); err == nil && oa != nil {
		owner = oa.AID
	}
	if owner == "" || rows[0].CallerAID != owner || rows[0].Transport != "owner" {
		t.Fatalf("the row names %q by %q, not the owner %q", rows[0].CallerAID, rows[0].Transport, owner)
	}
	if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last == nil || last.Computer != "" {
		t.Fatalf("the owner's change reads as %+v, %v", last, err)
	}
}

// Fails if taking the route off the owner-only list opened it to anybody but an
// authorised computer: a stranger, a website's page, an AI agent's token, a
// utility app's own key and a computer that is no longer authorised can neither
// read nor change it, directly or through a relay.
func TestNobodyElseSetsHowLongASignInLasts(t *testing.T) {
	onlyAddons(t, Addon{Name: "tokens",
		ResolveBearerToken: func(_ *CoreServer, _ *http.Request, token string, cc permission.CallerContext) (permission.CallerContext, bool) {
			if token != "an-ai-agents-token" {
				return cc, false
			}
			cc.CallerAID, cc.Scopes = "Eagent1", []string{"assets.manage"}
			return cc, true
		}})
	aw := newAnAppWorld(t)
	w := aw.cw
	removed := *w
	removed.ctlAID, removed.ctlSeed = w.anotherMachine(t, GradeEnrolled)
	if err := w.s.controllers().Revoke(removed.ctlAID); err != nil {
		t.Fatal(err)
	}
	callers := map[string]func(method, body string) *http.Request{
		"a stranger": func(m, b string) *http.Request { return remote(m, lifetimePath, b) },
		"a website's page": func(m, b string) *http.Request {
			r := local(m, lifetimePath, b)
			r.Header.Del(LocalOwnerSecretHeader)
			r.Header.Set("Origin", "https://site.example")
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			return r
		},
		"an AI agent": func(m, b string) *http.Request {
			r := remote(m, lifetimePath, b)
			r.Header.Set("Authorization", "Bearer an-ai-agents-token")
			return r
		},
		"a utility app":     func(m, b string) *http.Request { return aw.signedAsTheApp(t, m, lifetimePath, b) },
		"a computer let go": func(m, b string) *http.Request { return removed.fromTheComputer(t, m, lifetimePath, b) },
	}
	for name, ask := range callers {
		for _, relayed := range []bool{false, true} {
			for method, body := range map[string]string{http.MethodPut: thirtyDays, http.MethodGet: ""} {
				r := ask(method, body)
				if relayed {
					r.RemoteAddr = "127.0.0.1:51000"
					r.Header.Set("X-IA-Via-Ingress", "1")
				}
				if rec := answered(w.s, r); rec.Code != http.StatusForbidden {
					t.Errorf("%s, relayed %v: %s was answered %d: %s", name, relayed, method, rec.Code, rec.Body)
				}
			}
		}
	}
	if got := lifetimeKept(t, w.s); got != 0 {
		t.Fatalf("somebody who may not changed it to %d", got)
	}
	// The same requests do reach it from a computer that is authorised.
	if rec := answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, thirtyDays)); rec.Code != http.StatusOK {
		t.Fatalf("an authorised computer was answered %d: %s", rec.Code, rec.Body)
	}
}

// Fails while a computer is held to hours or to thirty days: it sets 45 seconds
// and a year, the record says each as a person would, and a time that is
// none is refused and not recorded.
func TestAnAuthorisedComputerSetsAnyLength(t *testing.T) {
	w := newControllerWorld(t)
	if err := w.s.assetHandler.Store.UpsertAsset(asset.Asset{ID: "chat", DisplayName: "Chat", AssetType: "app",
		DeviceFrontEnds: []string{asset.FrontEndBrowser}}); err != nil {
		t.Fatal(err)
	}
	put := func(body string) int {
		return answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, body)).Code
	}
	if code := put(`{"sign_in_lifetime_seconds":3153600001}`); code != http.StatusBadRequest {
		t.Fatalf("more than a hundred years was answered %d", code)
	}
	if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last != nil {
		t.Fatalf("a refused change is recorded: %+v %v", last, err)
	}
	for _, body := range []string{`{"sign_in_lifetime_seconds":45}`, `{"sign_in_lifetime_seconds":31536000}`} {
		if code := put(body); code != http.StatusOK {
			t.Fatalf("%s was answered %d", body, code)
		}
	}
	rows, err := w.s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: signInLifetimeChange})
	if err != nil || len(rows) != 4 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	for i, want := range map[int]string{0: "from=45 seconds to=1 year", 2: "from=12 hours to=45 seconds"} {
		if !strings.HasSuffix(rows[i].ArgsPreview, want) {
			t.Errorf("the row says %q, not %q", rows[i].ArgsPreview, want)
		}
	}
	rec := answered(w.s, w.fromTheComputer(t, http.MethodGet, lifetimePath, ""))
	var said struct {
		Seconds  int64 `json:"effective_seconds"`
		Hours    int   `json:"effective_hours"`
		Shortest int64 `json:"shortest_seconds"`
		Longest  int64 `json:"longest_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &said); err != nil || said.Seconds != 31536000 || said.Hours != 8760 ||
		said.Shortest != asset.MinSignInLifetimeSeconds || said.Longest != asset.MaxSignInLifetimeSeconds {
		t.Fatalf("the setting reads %+v, %v", said, err)
	}
}

// Fails if the change is made before it is recorded, or without its record:
// where the activity log cannot be written, is not open, or its rows cannot be
// signed, the change is refused and the time stays what it was.
func TestAChangeThatCannotBeRecordedIsNotMade(t *testing.T) {
	for name, breakIt := range map[string]func(s *CoreServer){
		"not written": func(s *CoreServer) { s.ActivityLog.Close() },
		"not open":    func(s *CoreServer) { s.ActivityLog = nil },
		"not signed":  func(s *CoreServer) { s.ActivityLog.SetEventSigner(aSignerThatCannot{}) },
	} {
		t.Run(name, func(t *testing.T) {
			w := aWorldWithAUtilityApp(t)
			breakIt(w.s)
			rec := answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, thirtyDays))
			if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "could not be recorded") {
				t.Errorf("answered %d: %s", rec.Code, rec.Body)
			}
			if got := lifetimeKept(t, w.s); got != 0 {
				t.Errorf("an unrecorded change was made: %d hours", got)
			}
		})
	}
}

type aSignerThatCannot struct{}

func (aSignerThatCannot) SignEvent([]byte) (string, string, error) {
	return "", "", http.ErrNotSupported
}

// Fails without the read a front end asks before it offers the change: the
// setting says an authorised computer may change it, and which one did last,
// by the name the owner gave it. The time it already has is no change.
func TestTheSettingSaysWhoChangedItLastAndWhoMay(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	read := func() (out struct {
		Effective  int                      `json:"effective_hours"`
		May        bool                     `json:"controller_may_set"`
		LastChange *signInLifetimeChangedBy `json:"last_change"`
	}) {
		t.Helper()
		rec := answered(w.s, w.fromTheComputer(t, http.MethodGet, lifetimePath, ""))
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("answered %d: %s", rec.Code, rec.Body)
		}
		return out
	}
	if got := read(); got.Effective != 12 || !got.May || got.LastChange != nil {
		t.Fatalf("before any change: %+v", got)
	}
	answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, thirtyDays))
	got := read()
	if got.Effective != 720 || got.LastChange == nil || got.LastChange.Computer != w.ctlAID ||
		got.LastChange.ComputerName != "the laptop in the study" || got.LastChange.At == "" {
		t.Fatalf("after the computer's change: %+v %+v", got, got.LastChange)
	}
	answered(w.s, local(http.MethodPut, lifetimePath, thirtyDays))
	if again := read(); again.LastChange == nil || *again.LastChange != *got.LastChange {
		t.Fatalf("setting the same time counted as a change: %+v", again.LastChange)
	}

	// The row keeps the name, so it is still told once the computer is let go.
	if err := w.s.controllers().Revoke(w.ctlAID); err != nil {
		t.Fatal(err)
	}
	if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last == nil || *last != *got.LastChange {
		t.Fatalf("once the computer is let go: %+v %v", last, err)
	}
	ownerReads := func() *signInLifetimeChangedBy {
		t.Helper()
		last, err := w.s.whoChangedSignInLifetimeLast("chat")
		if err != nil {
			t.Fatal(err)
		}
		return last
	}

	// A change recorded and then not saved is not the latest one.
	saved, err := w.s.recordSignInLifetime(local(http.MethodPut, lifetimePath, ""),
		asset.Asset{ID: "chat", DisplayName: "Chat", AssetType: "app"}, 720*time.Hour, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	saved(false)
	if last := ownerReads(); last == nil || *last != *got.LastChange {
		t.Fatalf("a change that was not saved is shown as the latest: %+v", last)
	}
}

// Fails if a name is cut short or read past its end: what the row keeps is read
// back as it was given, whatever it holds, and a long one stays valid text.
func TestAComputersNameIsReadBackFromItsRow(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	for name, want := range map[string]string{
		"Front desk":                    "Front desk",
		"a from_hours=1 to_hours=2 b":   "a from_hours=1 to_hours=2 b",
		"x computer_name=y":             "x computer_name=y",
		"a from=1 to=2 b":               "a from=1 to=2 b",
		strings.Repeat("ä", 80):         strings.Repeat("ä", 50),
		strings.Repeat("ä", 49) + "€€€": strings.Repeat("ä", 49),
	} {
		r := local(http.MethodPut, lifetimePath, "")
		r = r.WithContext(context.WithValue(r.Context(), controllerContextKey{}, ControllerGrant{ControllerAID: "Bgone", Label: name}))
		if _, err := w.s.recordSignInLifetime(r, asset.Asset{ID: "chat"}, 12*time.Hour, 24*time.Hour); err != nil {
			t.Fatal(err)
		}
		if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last == nil || last.ComputerName != want {
			t.Errorf("%q reads back as %+v, %v", name, last, err)
		}
	}
}

// Fails if a row written when the times were whole hours no longer gives the
// computer's name.
func TestAComputersNameIsReadBackFromAnEarlierRow(t *testing.T) {
	for row, want := range map[string]string{
		"asset=chat computer_name=Front desk from_hours=12 to_hours=720":     "Front desk",
		"asset=chat computer_name=a from=1 b from_hours=12 to_hours=720":     "a from=1 b",
		"asset=chat computer_name=a from_hours=1 b from=12 hours to=30 days": "a from_hours=1 b",
		"asset=chat from=12 hours to=30 days":                                "",
	} {
		if got := nameInTheRow(row); got != want {
			t.Errorf("%q gives %q, not %q", row, got, want)
		}
	}
}

// Fails if a time that could not be saved is in force, or if asking again then
// passes without a row: the save fails, the time stays, and the next try, which
// is saved, is recorded.
func TestATimeThatCouldNotBeSavedIsNotInForceAndTheRetryIsRecorded(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	file := filepath.Join(w.s.DataDir, store.AssetsFile)
	// A folder where the file belongs: nothing can be put in its place.
	for _, err := range []error{os.Rename(file, file+".kept"), os.MkdirAll(filepath.Join(file, "x"), 0o755)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	ask := func() int { return answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, thirtyDays)).Code }
	if code := ask(); code != http.StatusInternalServerError || lifetimeKept(t, w.s) != 0 {
		t.Fatalf("answered %d, and %d hours are in force", code, lifetimeKept(t, w.s))
	}
	if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last != nil {
		t.Fatalf("a change that was not saved is shown: %+v %v", last, err)
	}
	for _, err := range []error{os.Remove(filepath.Join(file, "x")), os.Remove(file), os.Rename(file+".kept", file)} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if code := ask(); code != http.StatusOK || lifetimeKept(t, w.s) != 720 {
		t.Fatalf("the retry was answered %d, and %d hours are in force", code, lifetimeKept(t, w.s))
	}
	if last, err := w.s.whoChangedSignInLifetimeLast("chat"); err != nil || last == nil || last.Computer != w.ctlAID {
		t.Fatalf("the retry is not recorded: %+v %v", last, err)
	}
}

// Where an identity has several owners, the row names the one who signed, and
// not the identity they own together.
func TestOfSeveralOwnersTheOneWhoSignedIsNamed(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	own := w.s.OwnerRootAID()
	w.s.KeriDriver = &driverfake.Engine{GetKelFunc: func(string) (*drivers.DriverKelResponse, error) {
		return &drivers.DriverKelResponse{AID: own, KEL: []map[string]interface{}{{"t": "icp", "i": own, "a": []interface{}{
			map[string]interface{}{"i": "EOWNER1", "s": "0", "d": "EOWNER1"},
			map[string]interface{}{"i": "EOWNER2", "s": "0", "d": "EOWNER2"},
		}}}}, nil
	}}
	r := admittedAsTheOwners(remote(http.MethodPut, lifetimePath, thirtyDays), ownerSigned, &OwnerAuthority{AID: "EOWNER2"})
	if _, err := w.s.recordSignInLifetime(r, asset.Asset{ID: "chat"}, 12*time.Hour, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	rows, err := w.s.ActivityLog.QueryInvocationEvents(activitylog.InvocationEventFilter{CapabilityID: signInLifetimeChange})
	if err != nil || len(rows) != 1 {
		t.Fatalf("%d rows: %v", len(rows), err)
	}
	if rows[0].CallerAID != "EOWNER2" {
		t.Fatalf("EOWNER2 signed, and the row names %s", rows[0].CallerAID)
	}
}
