package login

import (
	"fmt"
	"testing"
	"time"
)

// A sign-in prepared for the person's consent is kept for the challenge's ten
// minutes and no longer, and no number of codes scanned and never answered
// grows the store past its cap.
func TestAPreparedSignInLapsesAndTheStoreIsCapped(t *testing.T) {
	now := time.Now()
	s := NewPendingStore()
	s.now = func() time.Time { return now }

	s.Put("a", &pendingLogin{CreatedAt: now})
	if _, ok := s.Get("a"); !ok {
		t.Fatal("a sign-in just prepared was not kept")
	}
	now = now.Add(pendingLifetime + time.Second)
	if _, ok := s.Get("a"); ok {
		t.Fatal("a sign-in prepared longer ago than its challenge lasts was still kept")
	}
	if n := len(s.List()); n != 0 {
		t.Fatalf("a lapsed sign-in was listed (%d)", n)
	}

	for i := 0; i < pendingMax+20; i++ {
		s.Put(fmt.Sprint(i), &pendingLogin{CreatedAt: now.Add(time.Duration(i) * time.Millisecond)})
	}
	if n := len(s.pending); n > pendingMax {
		t.Fatalf("%d sign-ins kept, more than the %d allowed", n, pendingMax)
	}
	if _, ok := s.Get(fmt.Sprint(pendingMax + 19)); !ok {
		t.Fatal("the newest sign-in was dropped to make room")
	}
	if _, ok := s.Get("0"); ok {
		t.Fatal("the oldest sign-in was kept past the cap")
	}

	s.Put("shown", &pendingLogin{CreatedAt: now, Unlisted: true})
	for _, p := range s.List() {
		if p.Unlisted {
			t.Fatal("a sign-in already on its own consent screen was listed")
		}
	}
	if _, ok := s.Get("shown"); !ok {
		t.Fatal("an unlisted sign-in could not be approved")
	}

	// A challenge that says how long it lasts is kept that long, longer or
	// shorter than the ten minutes kept for one that does not.
	s = NewPendingStore()
	s.now = func() time.Time { return now }
	long := &ChallengeBundle{Expiry: now.Add(time.Hour).UTC().Format(time.RFC3339)}
	s.Put("long", &pendingLogin{CreatedAt: now, Bundle: long})
	short := &ChallengeBundle{Expiry: now.Add(time.Minute).UTC().Format(time.RFC3339)}
	s.Put("short", &pendingLogin{CreatedAt: now, Bundle: short})
	now = now.Add(pendingLifetime + time.Second)
	if _, ok := s.Get("long"); !ok {
		t.Fatal("a sign-in whose challenge lasts an hour lapsed after ten minutes")
	}
	if _, ok := s.Get("short"); ok {
		t.Fatal("a sign-in was kept past its challenge's own expiry")
	}

	// A scanned sign-in is checked again after ten minutes, however long its
	// challenge lasts.
	s.Put("scanned", &pendingLogin{CreatedAt: now, Bundle: long, Unlisted: true})
	now = now.Add(pendingLifetime + time.Second)
	if _, ok := s.Get("scanned"); ok {
		t.Fatal("a scanned sign-in was kept past ten minutes, so its site would not be checked again")
	}

	// A sign-in on the pending list stays listed when the same code is then
	// scanned and prepared for its own screen.
	s.Put("both", &pendingLogin{CreatedAt: now})
	s.Put("both", &pendingLogin{CreatedAt: now, Unlisted: true})
	listed := false
	for _, p := range s.List() {
		if p == s.pending["both"] {
			listed = true
		}
	}
	if !listed {
		t.Fatal("scanning a code took its sign-in off the pending list")
	}
}
