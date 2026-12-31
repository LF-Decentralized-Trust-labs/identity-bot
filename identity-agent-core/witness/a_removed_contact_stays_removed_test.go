package witness

import (
	"context"
	"reflect"
	"testing"
	"time"

	"identity-agent-core/store"
)

// removedMeanwhile is contacts of which the owner removes one as soon as it was
// read. A removal that has to wait for a change is left to finish after it.
type removedMeanwhile struct {
	*store.SQLiteStore
	aid  string
	done chan struct{}
}

func (r *removedMeanwhile) remove() {
	if r.done != nil {
		return
	}
	r.done = make(chan struct{})
	go func() { defer close(r.done); _ = r.SQLiteStore.DeleteContact(r.aid) }()
	select {
	case <-r.done:
	case <-time.After(100 * time.Millisecond):
	}
}

func (r *removedMeanwhile) GetContact(aid string) (*store.ContactRecord, error) {
	c, err := r.SQLiteStore.GetContact(aid)
	r.remove()
	return c, err
}

func (r *removedMeanwhile) ChangeContact(aid string, change func(*store.ContactRecord) error) error {
	return r.SQLiteStore.ChangeContact(aid, func(c *store.ContactRecord) error {
		r.remove()
		return change(c)
	})
}

// A contact the owner removes at the moment witnessing with them changes stays
// removed.
func TestAContactRemovedWhileItsWitnessingChangesStaysRemoved(t *testing.T) {
	const aid = "EWitness0000000000000000000000000000000000024"
	for name, change := range map[string]func(*Service){
		"it stopped answering": func(s *Service) { s.dropWitness(aid) },
		"it answers again":     func(s *Service) { s.resumeWitness(aid) },
		"it agreed":            func(s *Service) { _ = s.enrollWitnessForUs(aid, BackendDesktop) },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := testService(t)
			contacts, err := store.NewSQLiteStore(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { contacts.Close() })
			if err := contacts.SaveContact(store.ContactRecord{AID: aid, Alias: "Bob", Status: "accepted"}); err != nil {
				t.Fatal(err)
			}
			r := &removedMeanwhile{SQLiteStore: contacts, aid: aid}
			s.Contacts = r
			change(s)
			if r.done == nil {
				t.Fatal("the contact was not removed")
			}
			<-r.done
			if c, err := contacts.GetContact(aid); c != nil || err != nil {
				t.Errorf("the removed contact is back: %+v (%v)", c, err)
			}
		})
	}
}

// Undoing an enrolment brings back no contact removed since, and keeps what the
// owner changed since.
func TestUndoingAnEnrolmentLeavesTheContactAsTheOwnerHasIt(t *testing.T) {
	const aid = "EWitness0000000000000000000000000000000000024"
	for _, removed := range []bool{true, false} {
		s, mc := testService(t)
		mc.contacts[aid] = store.ContactRecord{AID: aid, Alias: "Bob", Status: "accepted"}
		undo, err := s.enrollWitnessForUsUndoably(aid, BackendDesktop)
		if err != nil {
			t.Fatal(err)
		}
		if removed {
			delete(mc.contacts, aid)
		} else {
			mc.contacts[aid] = store.ContactRecord{AID: aid, Alias: "Bobby", Status: "accepted", IsWitness: true}
		}
		if err := undo(); err != nil {
			t.Error(err)
		}
		if c, held := mc.contacts[aid]; held == removed || held && (c.Alias != "Bobby" || c.IsWitness) {
			t.Errorf("removed %v: held %v, %+v", removed, held, c)
		}
	}
}

// removesOnEnrolment is records of which the first write of an enrolment is the
// moment the owner removes the contact.
type removesOnEnrolment struct {
	Store
	remove func()
}

func (r removesOnEnrolment) SaveContactMeta(m ContactMeta) error {
	r.remove()
	return r.Store.SaveContactMeta(m)
}

// Whoever asks to be witnessed is made no contact by it: one removed while the
// request is answered stays removed.
func TestAContactRemovedWhileItsRequestIsAnsweredStaysRemoved(t *testing.T) {
	d := newDelegation(t)
	if c, _ := d.w.Contacts.GetContact(d.org); c == nil {
		t.Fatal("setup: the one who asks is no contact")
	}
	d.w.Store = removesOnEnrolment{d.w.Store, func() {
		d.mc.mu.Lock()
		defer d.mc.mu.Unlock()
		delete(d.mc.contacts, d.org)
	}}
	d.w.ProcessInboundRequest(context.Background(), signedRequestTo(d.w, d.org, false, d.orgSeed, time.Now()))
	if c, _ := d.mc.GetContact(d.org); c != nil {
		t.Errorf("the removed contact is back: %+v", c)
	}
}

// Witnessing for the delegate of an identity this agent witnesses for makes it no
// contact, and leaves one the owner has as it is.
func TestADelegateIsWitnessedAndItsContactIsTheOwnersAlone(t *testing.T) {
	for _, c := range []struct {
		name string
		held *store.ContactRecord
	}{
		{"never a contact, or removed", nil},
		{"declined", &store.ContactRecord{Alias: "Bob", Status: "rejected"}},
		{"accepted", &store.ContactRecord{Alias: "Bob", Status: "accepted", ContactCategory: "trusted"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := newDelegation(t)
			d.approved(t)
			if c.held != nil {
				c.held.AID = d.delegate
				d.mc.contacts[d.delegate] = *c.held
			}
			for i, ev := range []string{d.dipB64, d.interaction(t, d.delegate, d.delegate, 1)} {
				out, err := d.send(d.delegate, ev, d.delegateSeed)
				if err != nil || out["receipt"] == nil {
					t.Fatalf("event %d: %v (%v)", i, out, err)
				}
			}
			got, err := d.mc.GetContact(d.delegate)
			if err != nil || !reflect.DeepEqual(got, c.held) {
				t.Errorf("the contact is %+v (%v), want %+v", got, err, c.held)
			}
			if of := d.w.delegateOf(d.delegate); of != d.org {
				t.Errorf("it is the delegate of %q", of)
			}
		})
	}
}
