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
}
