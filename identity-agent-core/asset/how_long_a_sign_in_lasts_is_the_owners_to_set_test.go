package asset

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/store"
)

func aLifetimeHandler(t *testing.T, a ...Asset) (*Handler, http.Handler) {
	t.Helper()
	h, err := NewHandler(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range a {
		if err := h.Store.UpsertAsset(x); err != nil {
			t.Fatal(err)
		}
	}
	h.RecordSignInLifetime = func(*http.Request, Asset, time.Duration, time.Duration) (func(bool), error) {
		return func(bool) {}, nil
	}
	r := chi.NewRouter()
	r.Put("/assets/{id}/sign-in-lifetime", h.HandleSetSignInLifetime)
	return h, r
}

// Fails without the setting: the owner sets a utility app's sign-in lifetime,
// it is kept, and it is what a sign-in at the app is then given.
func TestTheOwnerSetsHowLongASignInToAUtilityAppLasts(t *testing.T) {
	h, r := aLifetimeHandler(t, Asset{ID: "chat", AssetType: "app"})
	if got := mustGet(t, h, "chat").SignInLifetime(); got != DefaultSignInLifetime {
		t.Fatalf("an app that has not said lasts %v, not the default %v", got, DefaultSignInLifetime)
	}
	if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":720}`); rec.Code != http.StatusOK {
		t.Fatalf("thirty days answered %d: %s", rec.Code, rec.Body)
	}
	if got := mustGet(t, h, "chat").SignInLifetime(); got != 30*24*time.Hour {
		t.Fatalf("the app's sign-in lasts %v after the owner set thirty days", got)
	}
	// Zero returns it to the default.
	if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":0}`); rec.Code != http.StatusOK {
		t.Fatalf("the default answered %d: %s", rec.Code, rec.Body)
	}
	if got := mustGet(t, h, "chat").SignInLifetime(); got != DefaultSignInLifetime {
		t.Fatalf("set back to the default, it lasts %v", got)
	}
}

// Fails while a time is held to whole hours or minutes, or to thirty days: any
// whole number of seconds is kept and given as it was set, and what a front end
// that knows only hours is answered beside it is never nothing.
func TestTheOwnerSetsAnyLengthInSeconds(t *testing.T) {
	const minute, hour, day = 60, 3600, 24 * 3600
	h, r := aLifetimeHandler(t, anAppInAWebPage())
	for _, c := range []struct {
		seconds, hours int64
		words          string
	}{
		{MinSignInLifetimeSeconds, 1, "20 seconds"}, {45, 1, "45 seconds"}, {minute, 1, "1 minute"}, {90, 1, "90 seconds"},
		{2 * minute, 1, "2 minutes"}, {hour, 1, "1 hour"}, {hour + 1, 1, "3601 seconds"}, {90 * minute, 1, "90 minutes"},
		{day, 24, "1 day"}, {25 * hour, 25, "25 hours"}, {90 * day, 90 * 24, "90 days"}, {365 * day, 8760, "1 year"},
		{366 * day, 366 * 24, "366 days"}, {MaxSignInLifetimeSeconds, 876000, "100 years"},
	} {
		rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", fmt.Sprintf(`{"sign_in_lifetime_seconds":%d}`, c.seconds))
		var said map[string]int64
		if err := json.Unmarshal(rec.Body.Bytes(), &said); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d: %s", c.words, rec.Code, rec.Body)
		}
		got := mustGet(t, h, "chat").SignInLifetime()
		if got != time.Duration(c.seconds)*time.Second || said["sign_in_lifetime_seconds"] != c.seconds ||
			said["effective_seconds"] != c.seconds || said["effective_hours"] != c.hours {
			t.Errorf("%s: a sign-in lasts %v, and the answer was %v", c.words, got, said)
		}
		if w := SignInLifetimeInWords(got); w != c.words {
			t.Errorf("%v is said as %q, want %q", got, w, c.words)
		}
		if now := time.Now(); !now.Add(got).After(now) {
			t.Errorf("%s from now is not later than now", c.words)
		}
	}
}

// Fails without the refusals: a time that is not a whole number of seconds,
// one too short to get in with, one so long that arithmetic on it would wrap round, one said twice, and
// one for an asset that is not a utility app are refused, and what was set stays.
func TestASignInLifetimeThatIsNoneIsRefused(t *testing.T) {
	h, r := aLifetimeHandler(t, Asset{ID: "chat", AssetType: "app", SignInLifetimeHours: 24}, Asset{ID: "site", AssetType: "website"})
	for _, body := range []string{
		`{"sign_in_lifetime_seconds":-1}`,
		`{"sign_in_lifetime_seconds":1}`,
		`{"sign_in_lifetime_seconds":19}`,
		`{"sign_in_lifetime_seconds":90.5}`,
		`{"sign_in_lifetime_seconds":3153600001}`,
		`{"sign_in_lifetime_seconds":9223372036854775807}`,
		`{"sign_in_lifetime_seconds":92233720368547758070}`,
		`{"sign_in_lifetime_seconds":3600,"sign_in_lifetime_hours":1}`,
		`{"sign_in_lifetime_hours":876001}`,
		`{"sign_in_lifetime_hours":-1}`,
		`{"sign_in_lifetime_hours":9223372036854775807}`,
		`{"sign_in_lifetime_hours":5124095576030432}`, // times 3600 wraps round to 3584 seconds
		`{"sign_in_lifetime_hours":"720h"}`,
		`{}`,
		`not json`,
	} {
		if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", body); rec.Code != http.StatusBadRequest ||
			!strings.Contains(rec.Body.String(), "whole number of seconds, from 20 to 3153600000 (100 years)") {
			t.Fatalf("%s answered %d: %s", body, rec.Code, rec.Body)
		}
	}
	if got := mustGet(t, h, "chat").SignInLifetime(); got != 24*time.Hour {
		t.Fatalf("a refused setting changed the app's to %v", got)
	}
	if rec := do(r, "PUT", "/assets/site/sign-in-lifetime", `{"sign_in_lifetime_seconds":86400}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("a website's lifetime was set: %d", rec.Code)
	}
	if rec := do(r, "PUT", "/assets/nobody/sign-in-lifetime", `{"sign_in_lifetime_seconds":86400}`); rec.Code != http.StatusNotFound {
		t.Fatalf("a missing asset answered %d", rec.Code)
	}
	if _, err := h.SetSignInLifetime("chat", 876001); err != ErrSignInLifetime {
		t.Fatalf("the add-on's way in took more than the bound: %v", err)
	}
}

// Fails if a record is read as longer than whoever wrote it meant. One from
// before the setting has the default, and one with hours alone, or with hours
// other than those its seconds were written with, was last set by a version that
// gives thirty days at most. An asset that is not a utility app has the default.
func TestARecordGivesNoMoreThanWhoeverWroteItMeant(t *testing.T) {
	var old Asset
	if err := json.Unmarshal([]byte(`{"id":"old","asset_type":"app","display_name":"old"}`), &old); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		a    Asset
		want time.Duration
	}{
		"an older record":           {old, DefaultSignInLifetime},
		"hours alone":               {Asset{AssetType: "app", SignInLifetimeHours: 36}, 36 * time.Hour},
		"one hour":                  {Asset{AssetType: "app", SignInLifetimeHours: 1}, time.Hour},
		"hours alone, over 30 days": {Asset{AssetType: "app", SignInLifetimeHours: 100000}, 30 * 24 * time.Hour},
		"negative":                  {Asset{AssetType: "app", SignInLifetimeHours: -5, SignInLifetimeSeconds: -5}, DefaultSignInLifetime},
		"ninety days":               {Asset{AssetType: "app", SignInLifetimeHours: 720, SignInLifetimeSeconds: 90 * 86400}, 90 * 24 * time.Hour},
		"hours set since":           {Asset{AssetType: "app", SignInLifetimeHours: 2, SignInLifetimeSeconds: 90 * 86400}, 2 * time.Hour},
		"the default set since":     {Asset{AssetType: "app", SignInLifetimeSeconds: 90 * 86400}, DefaultSignInLifetime},
		"past the bound":            {Asset{AssetType: "app", SignInLifetimeHours: 720, SignInLifetimeSeconds: 1 << 62}, MaxSignInLifetime},
		"a website that says one":   {Asset{AssetType: "website", SignInLifetimeHours: 720}, DefaultSignInLifetime},
	} {
		if got := c.a.SignInLifetime(); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func anAppInAWebPage() Asset {
	return Asset{ID: "chat", DisplayName: "Chat", AssetType: "app", FrontEndsDeclared: true,
		DeviceFrontEnds: []string{FrontEndBrowser, FrontEndInstalledApp}}
}

// anOlderVersion is what a version that knows only whole hours makes of the
// assets on disk: how long it lets a sign-in last, by its own rule, or 0 where
// it signs nobody in there. With saves, it also writes them back, without the
// fields it does not know.
func anOlderVersion(t *testing.T, dir, kind string, saves bool) time.Duration {
	t.Helper()
	path := filepath.Join(dir, store.AssetsFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var assets map[string]struct {
		Hours    int      `json:"sign_in_lifetime_hours"`
		Declared bool     `json:"front_ends_declared"`
		Offered  []string `json:"device_front_ends"`
		Off      []string `json:"front_ends_off"`
	}
	var whole map[string]map[string]any
	if err := errors.Join(json.Unmarshal(raw, &assets), json.Unmarshal(raw, &whole)); err != nil {
		t.Fatal(err)
	}
	if saves {
		delete(whole["chat"], "sign_in_lifetime_seconds")
		delete(whole["chat"], "sign_in_closed_before")
		raw, _ = json.Marshal(whole)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := assets["chat"]
	switch {
	case (a.Declared || len(a.Offered) > 0) && (!slices.Contains(a.Offered, kind) || slices.Contains(a.Off, kind)):
		return 0
	case a.Hours <= 0:
		return 12 * time.Hour
	case a.Hours > 720:
		return 720 * time.Hour
	}
	return time.Duration(a.Hours) * time.Hour
}

// Fails if going back to an older version makes a sign-in longer than the owner
// chose: it gives the same or less, or, for less than its shortest, an hour,
// signs nobody in. Coming forward again gives the owner's own choice and front
// ends where the older version saved nothing, and never more where it did.
func TestGoingBackToAnOlderVersionNeverMakesASignInLonger(t *testing.T) {
	for _, seconds := range []int64{20, 45, 60, 3599, 3600, 3601, 5400, 43199, 43200, 86400, 30 * 86400, 30*86400 + 1, 90 * 86400, MaxSignInLifetimeSeconds} {
		for _, saves := range []bool{false, true} {
			dir := t.TempDir()
			h, err := NewHandler(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.Store.UpsertAsset(anAppInAWebPage()); err != nil {
				t.Fatal(err)
			}
			if _, err := h.SetSignInLifetimeSeconds("chat", seconds); err != nil {
				t.Fatal(err)
			}
			chosen := time.Duration(seconds) * time.Second
			if here := mustGet(t, h, "chat"); here.FrontEndRefusal(FrontEndBrowser) != "" || here.SignInClosedBefore != nil {
				t.Fatalf("%v: nobody can sign in here: %+v", chosen, here)
			}
			for _, kind := range []string{FrontEndBrowser, FrontEndInstalledApp} {
				got := anOlderVersion(t, dir, kind, saves && kind == FrontEndInstalledApp)
				if got > chosen || (got == 0) != (seconds < 3600) {
					t.Errorf("%v: an older version gives a sign-in %v (%s)", chosen, got, kind)
				}
			}
			again, err := NewHandler(dir, nil)
			if err != nil {
				t.Fatal(err)
			}
			a := mustGet(t, again, "chat")
			open := a.FrontEndRefusal(FrontEndBrowser) == ""
			if !saves && (a.SignInLifetime() != chosen || !open) {
				t.Errorf("%v: back on this version it is %v, open %v", chosen, a.SignInLifetime(), open)
			}
			if saves && open && a.SignInLifetime() > chosen {
				t.Errorf("%v: after an older version saved, it is %v", chosen, a.SignInLifetime())
			}
			// Closed there, it waits for the owner, who then gives an hour, its
			// least, and not its default of twelve.
			if saves && seconds < 3600 && (open || a.SignInLifetime() != time.Hour) {
				t.Errorf("%v: after an older version saved, it is %v, open %v", chosen, a.SignInLifetime(), open)
			}
		}
	}
}

// Fails if what an older version is told of a length under an hour touches more
// than it must: a front end the owner switched off stays off here, and an
// installed app whose key must be in hardware, whose sign-in does not lapse, is
// left on. A utility app that never said which front ends it has cannot be closed
// that way, so such a length is refused for it.
func TestALengthUnderAnHourClosesOnlyWhatWouldLastLonger(t *testing.T) {
	a := anAppInAWebPage()
	a.RequireHardwareKey = true
	h, _ := aLifetimeHandler(t, a, Asset{ID: "undeclared", AssetType: "app"})
	if _, err := h.SetSignInLifetimeSeconds("chat", 300); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(h.Store.assetsPath)
	if got := anOlderVersion(t, dir, FrontEndBrowser, false); got != 0 {
		t.Errorf("a web page signs in for %v on an older version", got)
	}
	if got := anOlderVersion(t, dir, FrontEndInstalledApp, false); got == 0 {
		t.Error("an installed app with a hardware key was closed")
	}
	if err := h.ChangeAsset("chat", func(a *Asset) { a.FrontEndsOff = []string{FrontEndInstalledApp} }); err != nil {
		t.Fatal(err)
	}
	again, err := NewHandler(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if off := mustGet(t, again, "chat").FrontEndsOff; !slices.Equal(off, []string{FrontEndInstalledApp}) {
		t.Errorf("the owner's own switches read back as %v", off)
	}
	if _, err := h.SetSignInLifetimeSeconds("undeclared", 3599); !errors.Is(err, ErrSignInLifetimeNeedsFrontEnds) {
		t.Errorf("under an hour for a utility app that has not said its front ends: %v", err)
	}
	if _, err := h.SetSignInLifetimeSeconds("undeclared", 3600); err != nil {
		t.Errorf("an hour for it: %v", err)
	}
}

// Fails without the record coming first: a change is written down with the time
// before and after while the old time still stands, one that cannot be written
// is not made, and neither is one where nothing records.
func TestASignInLifetimeIsRecordedBeforeItIsChanged(t *testing.T) {
	h, r := aLifetimeHandler(t, Asset{ID: "chat", AssetType: "app", SignInLifetimeHours: 24})
	var said []string
	h.RecordSignInLifetime = func(_ *http.Request, a Asset, from, to time.Duration) (func(bool), error) {
		said = append(said, fmt.Sprint(a.ID, " ", from, " ", to, " kept ", mustGet(t, h, "chat").SignInLifetimeHours))
		return func(saved bool) { said = append(said, fmt.Sprint("saved ", saved)) }, nil
	}
	if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":0}`); rec.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", rec.Code, rec.Body)
	}
	if want := "[chat 24h0m0s 12h0m0s kept 24 saved true]"; fmt.Sprint(said) != want {
		t.Fatalf("recorded %v, want %v", said, want)
	}
	for name, record := range map[string]func(*http.Request, Asset, time.Duration, time.Duration) (func(bool), error){
		"refuses": func(*http.Request, Asset, time.Duration, time.Duration) (func(bool), error) {
			return nil, errors.New("full")
		},
		"is missing": nil,
	} {
		h.RecordSignInLifetime = record
		if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":720}`); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("the record %s: answered %d", name, rec.Code)
		}
		if got := mustGet(t, h, "chat").SignInLifetimeHours; got != 0 {
			t.Errorf("the record %s, and the time was changed to %d", name, got)
		}
	}
}

func mustGet(t *testing.T, h *Handler, id string) Asset {
	t.Helper()
	a, ok, err := h.Store.GetAsset(id)
	if err != nil || !ok {
		t.Fatalf("asset %s: %v %v", id, ok, err)
	}
	return a
}

// The sign-ins already made are held to the time so far before it is changed,
// and to the new one once it is saved; where the first cannot be done, nothing
// is changed or recorded.
func TestSignInsAreHeldBeforeAndAfterTheTimeIsChanged(t *testing.T) {
	h, r := aLifetimeHandler(t, Asset{ID: "chat", AssetType: "app", SignInLifetimeHours: 24})
	var held []string
	var fails error
	h.HoldSignIns = func(id string) error {
		held = append(held, fmt.Sprint(id, " ", mustGet(t, h, id).SignInLifetime()))
		return fails
	}
	if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":720}`); rec.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", rec.Code, rec.Body)
	}
	if want := "[chat 24h0m0s chat 720h0m0s]"; fmt.Sprint(held) != want {
		t.Fatalf("held %v, want %v", held, want)
	}
	fails = errors.New("full")
	h.RecordSignInLifetime = func(*http.Request, Asset, time.Duration, time.Duration) (func(bool), error) {
		t.Error("a change that is not made was recorded")
		return func(bool) {}, nil
	}
	if rec := do(r, "PUT", "/assets/chat/sign-in-lifetime", `{"sign_in_lifetime_hours":1}`); rec.Code != http.StatusInternalServerError {
		t.Fatalf("answered %d: %s", rec.Code, rec.Body)
	}
	if got := mustGet(t, h, "chat").SignInLifetimeHours; got != 720 {
		t.Fatalf("the time was changed to %d", got)
	}
}
