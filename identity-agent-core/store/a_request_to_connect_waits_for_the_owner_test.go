package store

import (
	"slices"
	"strconv"
	"sync"
	"testing"
)

func contactsHeld(t *testing.T, s contactsInTest) []string {
	t.Helper()
	all, err := s.GetContacts()
	if err != nil {
		t.Fatal(err)
	}
	var aids []string
	for _, c := range all {
		aids = append(aids, c.AID)
	}
	slices.Sort(aids)
	return aids
}

// The request that has waited longest makes room, by when it came and, within
// one second, by which was kept first. A new one is kept even where the clock
// now says it is the oldest.
func TestTheRequestThatWaitedLongestMakesRoom(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			for _, r := range []struct{ aid, came string }{
				{"ELate", "2026-01-03T00:00:00Z"},
				{"EFirst", "2026-01-01T00:00:00Z"},
				{"ESecondA", "2026-01-02T00:00:00Z"},
				{"ESecondB", "2026-01-02T00:00:00Z"},
			} {
				if kept, err := s.KeepRequestToConnect(ContactRecord{AID: r.aid, DiscoveredAt: r.came}, 3); err != nil || !kept {
					t.Fatalf("%s: %v %v", r.aid, kept, err)
				}
			}
			if got, want := contactsHeld(t, s), []string{"ELate", "ESecondA", "ESecondB"}; !slices.Equal(got, want) {
				t.Fatalf("held %v, want %v", got, want)
			}
			if kept, err := s.KeepRequestToConnect(ContactRecord{AID: "EClockSetBack", DiscoveredAt: "2020-01-01T00:00:00Z"}, 3); err != nil || !kept {
				t.Fatalf("%v %v", kept, err)
			}
			if got, want := contactsHeld(t, s), []string{"EClockSetBack", "ELate", "ESecondB"}; !slices.Equal(got, want) {
				t.Fatalf("held %v, want %v", got, want)
			}
		})
	}
}

// A contact that is held is left as it is, and makes no room.
func TestARequestFromAContactThatIsHeldChangesNothing(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.SaveContact(ContactRecord{AID: "EBob", Alias: "Bob", Status: "rejected"}); err != nil {
				t.Fatal(err)
			}
			if _, err := s.KeepRequestToConnect(ContactRecord{AID: "EAnn"}, 1); err != nil {
				t.Fatal(err)
			}
			for _, aid := range []string{"EBob", "EAnn"} {
				if kept, err := s.KeepRequestToConnect(ContactRecord{AID: aid, Alias: "again"}, 1); err != nil || kept {
					t.Errorf("%s: %v %v", aid, kept, err)
				}
			}
			if c, err := s.GetContact("EBob"); err != nil || c == nil || c.Status != "rejected" || c.Alias != "Bob" {
				t.Errorf("%+v (%v)", c, err)
			}
			if got, want := contactsHeld(t, s), []string{"EAnn", "EBob"}; !slices.Equal(got, want) {
				t.Errorf("held %v, want %v", got, want)
			}
		})
	}
}

// Whoever the owner accepts while requests keep coming stays accepted, or was
// gone before: never both answered and deleted.
func TestAContactAcceptedWhileRequestsArriveIsKept(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			for i := range 30 {
				bob := "EBob" + strconv.Itoa(i)
				if _, err := s.KeepRequestToConnect(ContactRecord{AID: bob}, 2); err != nil {
					t.Fatal(err)
				}
				var accepted error
				var wg sync.WaitGroup
				wg.Go(func() {
					accepted = s.ChangeContact(bob, func(c *ContactRecord) error { c.Status = "accepted"; return nil })
				})
				for j := range 3 {
					wg.Go(func() {
						if _, err := s.KeepRequestToConnect(ContactRecord{AID: bob + "-" + strconv.Itoa(j)}, 2); err != nil {
							t.Error(err)
						}
					})
				}
				wg.Wait()
				c, err := s.GetContact(bob)
				if err != nil || (accepted == nil) != (c != nil) || c != nil && c.Status != "accepted" {
					t.Fatalf("accepting answered %v, and the contact is %+v (%v)", accepted, c, err)
				}
			}
		})
	}
}
