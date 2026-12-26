package server

import (
	"encoding/json"
	"math/rand"
	"net/http"
	"os"
	"testing"
	"time"

	"identity-agent-core/asset"
	"identity-agent-core/login"
)

const anHour, aDay = 3600, 24 * 3600 // in seconds

// aPersonSignedIn is a utility app whose sign-ins last this many seconds, and
// Pat, who approved one of them this long ago.
type aPersonSignedIn struct {
	*aWebsiteWorld
	approved time.Time
}

func patSignedIn(t *testing.T, seconds int64, ago time.Duration) *aPersonSignedIn {
	t.Helper()
	w := anOrganisationWithAWebsite(t, asset.EnrollmentPolicy{Mode: asset.EnrollmentOpen})
	w.org.wireAssetHandlerHooks(w.org.assetHandler)
	a, _, err := w.org.assetHandler.Store.GetAsset(theWebsite)
	if err != nil {
		t.Fatal(err)
	}
	a.AssetType, a.DeviceFrontEnds = "app", []string{asset.FrontEndBrowser, asset.FrontEndInstalledApp}
	if err := w.org.assetHandler.Store.UpsertAsset(a); err != nil {
		t.Fatal(err)
	}
	p := &aPersonSignedIn{aWebsiteWorld: w, approved: time.Now().UTC().Add(-ago)}
	p.set(t, seconds)
	a, _, _ = w.org.assetHandler.Store.GetAsset(theWebsite)
	if err := w.org.browserKeys().Record(theWebsite, "Epat", aBrowserKey, p.approved.Add(a.SignInLifetime()), p.approved, nil); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *aPersonSignedIn) set(t *testing.T, seconds int64) {
	t.Helper()
	if _, err := p.org.assetHandler.SetSignInLifetimeSeconds(theWebsite, seconds); err != nil {
		t.Fatal(err)
	}
}

// speaksFor is how long after its approval the key stops speaking, as a utility
// app's back end is told; zero when it speaks no more.
func (p *aPersonSignedIn) speaksFor(t *testing.T) time.Duration {
	t.Helper()
	until, speaks, err := p.org.browserKeySpeaksUntil(theWebsite, "Epat", aBrowserKey)
	if err != nil {
		t.Fatal(err)
	}
	if speaks != p.org.appKeyStillSpeaks(theWebsite, aBrowserKey, "Epat") {
		t.Fatal("two readings of the same key differ")
	}
	if !speaks {
		return 0
	}
	return until.Sub(p.approved)
}

// kept is the record as it is on disk.
func (p *aPersonSignedIn) kept(t *testing.T) map[string]map[string]any {
	t.Helper()
	raw, err := os.ReadFile(p.org.browserKeys().path())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func (p *aPersonSignedIn) keep(t *testing.T, all map[string]map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(all)
	if err := os.WriteFile(p.org.browserKeys().path(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A sign-in already made lasts to the earlier of its own end and its approval
// plus the time now set, whichever way the time is changed and however often.
func TestAShorterTimeCountsAtOnceAndALongerOneFromTheNextSignIn(t *testing.T) {
	const hour, twelve, month = anHour, 12 * anHour, 30 * aDay
	for name, c := range map[string]struct {
		given int64
		ago   time.Duration
		set   []int64
		want  time.Duration // after the approval; 0: over
	}{
		"shorter, and still to come":     {month, 2 * time.Hour, []int64{twelve}, 12 * time.Hour},
		"shorter, and past":              {month, 2 * time.Hour, []int64{hour}, 0},
		"longer":                         {twelve, 2 * time.Hour, []int64{month}, 12 * time.Hour},
		"back to the default, shorter":   {month, 13 * time.Hour, []int64{0}, 0},
		"back to the default, longer":    {3 * hour, 2 * time.Hour, []int64{0}, 3 * time.Hour},
		"ended, then longer again":       {month, 2 * time.Hour, []int64{hour, month}, 0},
		"ended, then the default":        {month, 2 * time.Hour, []int64{hour, 0}, 0},
		"shortened, then longer again":   {month, 2 * time.Hour, []int64{twelve, month}, 12 * time.Hour},
		"from years to seconds and back": {asset.MaxSignInLifetimeSeconds, 2 * time.Minute, []int64{asset.MinSignInLifetimeSeconds, asset.MaxSignInLifetimeSeconds}, 0},
		"the same time set again":        {month, 2 * time.Hour, []int64{month}, 30 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			p := patSignedIn(t, c.given, c.ago)
			for _, m := range c.set {
				p.set(t, m)
			}
			if got := p.speaksFor(t); got != c.want {
				t.Fatalf("the key speaks for %v after its approval, not %v", got, c.want)
			}
		})
	}
}

// Each use asks for the setting, also where the records were not brought down
// when it was changed; and every list and count reads the same.
func TestEachUseIsHeldToTheTimeSetNow(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 2*time.Hour)
	p.org.assetHandler.HoldSignIns = nil
	p.set(t, anHour)
	if len(p.kept(t)) != 1 {
		t.Fatal("this is about a record that was not brought down")
	}
	if got := p.speaksFor(t); got != 0 {
		t.Fatalf("the key speaks for %v", got)
	}
	bk, now := p.org.browserKeys(), time.Now()
	if _, ok := bk.Find("Epat", aBrowserKey, now); ok {
		t.Error("a list signed with the key is taken")
	}
	if n := len(bk.Of(theWebsite, "Epat", now)); n != 0 {
		t.Errorf("%d keys of the person speak", n)
	}
	if _, any := bk.oldestSignIn(theWebsite, now); any {
		t.Error("somebody is said to be signed in")
	}
}

// The record on disk holds the earlier end, which is all an earlier version
// reads, and one that is over is gone from it.
func TestAnEarlierVersionFindsTheEarlierEnd(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 2*time.Hour)
	p.set(t, 12*anHour)
	kept := p.kept(t)
	if len(kept) != 1 {
		t.Fatalf("%d records are kept", len(kept))
	}
	for _, r := range kept {
		if until, err := time.Parse(time.RFC3339Nano, r["until"].(string)); err != nil || !until.Equal(p.approved.Add(12*time.Hour)) {
			t.Fatalf("an earlier version reads %v (%v)", r["until"], err)
		}
	}
	p.set(t, anHour)
	if n := len(p.kept(t)); n != 0 {
		t.Fatalf("%d records are kept of sign-ins that are over", n)
	}
}

// A record with no time of approval, from an earlier version, keeps the end it
// has while the time stays as it was, is held to a shorter one from then on, and
// is over where its end shows that it was given longer than is set now.
func TestASignInKeptWithNoTimeOfApprovalIsNeverLonger(t *testing.T) {
	undated := func(t *testing.T, given int64, ago time.Duration) *aPersonSignedIn {
		p := patSignedIn(t, given, ago)
		all := p.kept(t)
		for _, r := range all {
			delete(r, "approved")
		}
		p.keep(t, all)
		return p
	}
	t.Run("the time is as it was", func(t *testing.T) {
		p := undated(t, 0, 2*time.Hour)
		if got := p.speaksFor(t); got != 12*time.Hour {
			t.Fatalf("it speaks for %v", got)
		}
		for _, r := range p.kept(t) {
			if at, err := time.Parse(time.RFC3339Nano, r["approved"].(string)); err != nil || !at.Equal(p.approved) {
				t.Fatalf("its approval is kept as %v (%v), not %v", r["approved"], err, p.approved)
			}
		}
	})
	t.Run("a shorter time is its first use here", func(t *testing.T) {
		p := undated(t, 0, 2*time.Hour)
		p.set(t, anHour)
		if got := p.speaksFor(t); got != 0 {
			t.Fatalf("it speaks for %v", got)
		}
	})
	t.Run("an earlier version set a shorter time", func(t *testing.T) {
		p := undated(t, 30*aDay, 2*time.Hour)
		p.org.assetHandler.HoldSignIns = nil
		a, _, _ := p.org.assetHandler.Store.GetAsset(theWebsite)
		a.SignInLifetimeSeconds, a.SignInLifetimeHours = 0, 24
		if err := p.org.assetHandler.Store.UpsertAsset(a); err != nil {
			t.Fatal(err)
		}
		// Not once, at its first use here, either.
		if got := p.speaksFor(t); got != 0 {
			t.Fatalf("it speaks for %v", got)
		}
		// For good: its end does not come within a day of now later on.
		if _, ok := p.org.browserKeys().Get(theWebsite, aBrowserKey, time.Now().Add(29*24*time.Hour)); ok {
			t.Fatal("it speaks again later")
		}
		for _, r := range p.kept(t) {
			if until, err := time.Parse(time.RFC3339Nano, r["until"].(string)); err != nil || until.After(time.Now()) {
				t.Fatalf("its end is kept as %v (%v)", r["until"], err)
			}
		}
	})
}

// A hardware key's grant has no end and none is given to it; a key in software
// is held like a browser's, and its back end is told when that ends it.
func TestAShorterTimeAndInstalledFrontEnds(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 2*time.Hour)
	hw, sw := newSoftwareKey(t).tp, newSoftwareKey(t).tp
	var told []browserKeyRecord
	bk := p.org.browserKeys()
	bk.ended = func(r []browserKeyRecord) { told = append(told, r...) }
	if err := bk.RecordAppKeyAt("https://app.example", theWebsite, "Ehal", hw, p.approved, nil, installedAppFact{Platform: "android"}); err != nil {
		t.Fatal(err)
	}
	if err := bk.RecordSoftwareAppKeyAt("https://app.example", theWebsite, "Esue", sw, p.approved.Add(30*24*time.Hour), p.approved, nil, installedAppFact{Platform: PlatformSoftware}); err != nil {
		t.Fatal(err)
	}
	p.org.assetHandler.HoldSignIns = func(id string) error { return bk.holdTo(id, time.Now()) }
	p.set(t, anHour)
	if until, speaks := p.org.keySpeaksUntil(theWebsite, "Ehal", hw, time.Now()); !speaks || !until.IsZero() {
		t.Fatalf("a hardware key speaks %v, until %v", speaks, until)
	}
	if _, speaks := p.org.keySpeaksUntil(theWebsite, "Esue", sw, time.Now()); speaks {
		t.Fatal("a key in software still speaks")
	}
	if len(told) != 1 || told[0].Thumbprint != sw {
		t.Fatalf("told of %+v", told)
	}
}

// A sign-in at another asset is not touched by this one's time.
func TestAShorterTimeIsOneUtilityAppsOwn(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 2*time.Hour)
	if err := p.org.assetHandler.Store.UpsertAsset(asset.Asset{ID: "notes", AssetType: "app", SignInLifetimeHours: 720}); err != nil {
		t.Fatal(err)
	}
	if err := p.org.browserKeys().Record("notes", "Epat", anotherBrowserKey, p.approved.Add(30*24*time.Hour), p.approved, nil); err != nil {
		t.Fatal(err)
	}
	p.set(t, anHour)
	if r, ok := p.org.browserKeys().Get("notes", anotherBrowserKey, time.Now()); !ok || !r.Until.Equal(p.approved.Add(30*24*time.Hour)) {
		t.Fatalf("it speaks %v, until %v", ok, r.Until)
	}
}

// While the sign-ins already made cannot be held, the time is not changed: a
// longer one could bring back one that has ended.
func TestTheTimeIsNotChangedWhereSignInsCannotBeHeld(t *testing.T) {
	p := patSignedIn(t, anHour, 2*time.Hour)
	file := p.org.browserKeys().path()
	if err := os.WriteFile(file, []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := p.org.assetHandler.SetSignInLifetimeSeconds(theWebsite, 30*aDay); err == nil {
		t.Fatal("the time was changed")
	}
	if a, _, _ := p.org.assetHandler.Store.GetAsset(theWebsite); a.SignInLifetime() != time.Hour {
		t.Fatalf("a sign-in lasts %v", a.SignInLifetime())
	}
}

// A sign-in under way when the time is shortened gets the shorter one: started
// before and approved after, or approved just before and written down just after.
func TestASignInUnderWayWhileTheTimeIsShortenedGetsTheShorterOne(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 0)
	req := aBrowserKeyChallenge(t, p.aWebsiteWorld, anotherBrowserKey)
	p.set(t, anHour)
	before := time.Now()
	if _, err := aPersonsIdentityAgent(t).Approve(login.StartLoginRequest{SessionToken: req.SessionToken, RPSessionURL: p.srv.URL}); err != nil {
		t.Fatal(err)
	}
	if r, ok := p.org.browserKeys().Get(theWebsite, anotherBrowserKey, time.Now()); !ok || r.Until.After(time.Now().Add(time.Hour)) || r.Until.Before(before.Add(time.Hour).Add(-time.Second)) {
		t.Fatalf("it speaks %v, until %v", ok, r.Until)
	}
	now := time.Now().UTC()
	if err := p.org.browserKeys().Record(theWebsite, "Epat", aBrowserKey, now.Add(30*24*time.Hour), now, nil); err != nil {
		t.Fatal(err)
	}
	if r, ok := p.org.browserKeys().Get(theWebsite, aBrowserKey, time.Now()); !ok || !r.Until.Equal(now.Add(time.Hour)) {
		t.Fatalf("it speaks %v, until %v", ok, r.Until)
	}
}

// The end is a moment of this computer's clock: the key speaks up to it and not
// at it.
func TestAKeySpeaksUpToItsEnd(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 0)
	p.set(t, anHour)
	end := p.approved.Add(time.Hour)
	bk := p.org.browserKeys()
	if _, ok := bk.Get(theWebsite, aBrowserKey, end.Add(-time.Nanosecond)); !ok {
		t.Error("it does not speak just before its end")
	}
	if _, ok := bk.Get(theWebsite, aBrowserKey, end); ok {
		t.Error("it speaks at its end")
	}
}

// A sign-in approved while this computer's clock was a year ahead is counted from
// the first use after the clock was put right, once: it lasts the time set, and
// not a year more. The clock may be put right before the owner sets a shorter
// time, after it, or with no change of the time at all.
func TestAnApprovalInTheFutureIsCountedFromNow(t *testing.T) {
	const year = 365 * 24 * time.Hour
	for name, c := range map[string]struct {
		set  func(p *aPersonSignedIn)
		want time.Duration
	}{
		"put right, then a shorter time": {func(p *aPersonSignedIn) { p.set(t, 20) }, 20 * time.Second},
		"a shorter time, then put right": {func(p *aPersonSignedIn) {
			bk := p.org.browserKeys()
			p.org.assetHandler.HoldSignIns = func(id string) error { return bk.holdTo(id, p.approved.Add(time.Minute)) }
			p.set(t, 3600)
		}, time.Hour},
		"a longer time, then put right": {func(p *aPersonSignedIn) {
			bk := p.org.browserKeys()
			p.org.assetHandler.HoldSignIns = func(id string) error { return bk.holdTo(id, p.approved.Add(time.Minute)) }
			p.set(t, asset.MaxSignInLifetimeSeconds)
		}, 30 * 24 * time.Hour},
		"no change of the time": {func(*aPersonSignedIn) {}, 30 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			p := patSignedIn(t, 30*aDay, -year)
			c.set(p)
			bk, before := p.org.browserKeys(), time.Now()
			r, ok := bk.Get(theWebsite, aBrowserKey, before)
			// The change of the time may have counted it a moment before this use.
			if !ok || r.Until.After(before.Add(c.want)) || r.Until.Before(before.Add(c.want-5*time.Second)) {
				t.Fatalf("it speaks %v, for another %v, not %v", ok, r.Until.Sub(before), c.want)
			}
			// Later uses do not count it again, and nor does a restart.
			if again, ok := p.org.browserKeys().Get(theWebsite, aBrowserKey, before.Add(c.want/2)); !ok || !again.Until.Equal(r.Until) {
				t.Fatalf("at a later use it speaks %v, until %v, not %v", ok, again.Until, r.Until)
			}
			if _, ok := bk.Get(theWebsite, aBrowserKey, r.Until); ok {
				t.Fatal("it speaks past that")
			}
		})
	}
}

// However the clock jumps and the time is changed, a sign-in's end never moves
// later, and it never has more left than the hour it was approved for.
func TestAJumpingClockNeverMakesASignInLonger(t *testing.T) {
	for seed := int64(0); seed < 12; seed++ {
		rnd := rand.New(rand.NewSource(seed))
		p := patSignedIn(t, 3600, 0)
		bk, clock, end := p.org.browserKeys(), p.approved, p.approved.Add(time.Hour)
		p.org.assetHandler.HoldSignIns = func(id string) error { return bk.holdTo(id, clock) }
		for i := 0; i < 40; i++ {
			clock = clock.Add(time.Duration(rnd.Int63n(int64(4*time.Hour))) - 2*time.Hour)
			if rnd.Intn(3) == 0 {
				p.set(t, []int64{20, 600, 3600, 30 * aDay, asset.MaxSignInLifetimeSeconds}[rnd.Intn(5)])
			}
			r, ok := bk.Get(theWebsite, aBrowserKey, clock)
			if !ok {
				continue
			}
			if r.Until.After(end) || r.Until.Sub(clock) > time.Hour {
				t.Fatalf("seed %d: it speaks until %v, for another %v; it had until %v", seed, r.Until, r.Until.Sub(clock), end)
			}
			end = r.Until
		}
	}
}

// The setting says that a shorter time counts at once, and when the oldest
// sign-in was approved, so that a front end can say whom a time signs out
// before it is saved; nothing in it names anybody.
func TestTheSettingSaysWhenTheOldestSignInWasApproved(t *testing.T) {
	w := aWorldWithAUtilityApp(t)
	read := func() map[string]any {
		rec := answered(w.s, w.fromTheComputer(t, http.MethodGet, lifetimePath, ""))
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("answered %d: %s", rec.Code, rec.Body)
		}
		return out
	}
	out := read()
	if _, said := out["oldest_sign_in"]; said || out["shorter_counts_at_once"] != true {
		t.Fatalf("with nobody signed in: %v", out)
	}
	now := time.Now().UTC().Truncate(time.Second)
	// In the order they were approved: the hardware key's long ago, then 10 and 5
	// hours ago, and now.
	if err := w.s.browserKeys().RecordAppKey("chat", "Ehal", newSoftwareKey(t).tp, now.Add(-900*time.Hour), nil, installedAppFact{Platform: "android"}); err != nil {
		t.Fatal(err)
	}
	for i, k := range []string{aBrowserKey, anotherBrowserKey, newSoftwareKey(t).tp} {
		at := now.Add(-time.Duration(10-i*5) * time.Hour)
		if err := w.s.browserKeys().Record("chat", "Epat", k, at.Add(12*time.Hour), at, nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := read()["oldest_sign_in"]; got != now.Add(-10*time.Hour).Format(time.RFC3339) {
		t.Fatalf("the oldest sign-in is said to be of %v", got)
	}
	// Through the route, as an owner's computer sets it.
	if rec := answered(w.s, w.fromTheComputer(t, http.MethodPut, lifetimePath, `{"sign_in_lifetime_hours":6}`)); rec.Code != http.StatusOK {
		t.Fatalf("answered %d: %s", rec.Code, rec.Body)
	}
	if got := read()["oldest_sign_in"]; got != now.Add(-5*time.Hour).Format(time.RFC3339) {
		t.Fatalf("after a shorter time the oldest is of %v", got)
	}
}

// A restore removes the record of who is signed in only while nobody is between
// reading and saving it: that save would write the old record back.
func TestARestoreRemovesWhoIsSignedInWhileNothingSavesIt(t *testing.T) {
	p := patSignedIn(t, 30*aDay, 0)
	remove, done := p.org.recoveryService().WhileNoSignInIsSaved, make(chan error, 1)
	browserKeysLock.Lock()
	go func() { done <- remove(func() error { return os.Remove(p.org.browserKeys().path()) }) }()
	select {
	case <-done:
		browserKeysLock.Unlock()
		t.Fatal("it was removed while a sign-in was being saved")
	case <-time.After(200 * time.Millisecond):
	}
	browserKeysLock.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if p.speaksFor(t) != 0 {
		t.Fatal("it still speaks")
	}
}
