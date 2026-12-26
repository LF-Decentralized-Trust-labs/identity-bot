package store

import (
	"errors"
	"strconv"
	"sync"
	"testing"
)

type contactsInTest interface {
	SaveContact(ContactRecord) error
	ChangeContact(string, func(*ContactRecord) error) error
	GetContact(string) (*ContactRecord, error)
	GetContacts() ([]ContactRecord, error)
	DeleteContact(string) error
	KeepRequestToConnect(ContactRecord, int) (bool, error)
}

func bothContactStores(t *testing.T) map[string]contactsInTest {
	t.Helper()
	sqlite, err := NewSQLiteStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlite.Close() })
	files, err := NewFileStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]contactsInTest{"sqlite": sqlite, "files": files}
}

// A contact that is removed while others change it stays removed.
func TestAContactRemovedWhileItIsChangedIsGone(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			for i := range 40 {
				aid := "EBob" + strconv.Itoa(i)
				if err := s.SaveContact(ContactRecord{AID: aid, Alias: "Bob", Status: "accepted"}); err != nil {
					t.Fatal(err)
				}
				var wg sync.WaitGroup
				for range 4 {
					wg.Go(func() {
						err := s.ChangeContact(aid, func(c *ContactRecord) error { c.IsWitness = true; return nil })
						if err != nil && !errors.Is(err, ErrNoSuchContact) {
							t.Error(err)
						}
					})
				}
				wg.Go(func() {
					if err := s.DeleteContact(aid); err != nil {
						t.Error(err)
					}
				})
				wg.Wait()
				if c, err := s.GetContact(aid); c != nil || err != nil {
					t.Fatalf("the removed contact is back: %+v (%v)", c, err)
				}
			}
		})
	}
}

// Two changes of one contact at once are both kept.
func TestChangesOfOneContactAtOnceAreAllKept(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.SaveContact(ContactRecord{AID: "EBob", Alias: "0", Status: "accepted"}); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			for range 40 {
				wg.Go(func() {
					if err := s.ChangeContact("EBob", func(c *ContactRecord) error {
						n, err := strconv.Atoi(c.Alias)
						c.Alias = strconv.Itoa(n + 1)
						return err
					}); err != nil {
						t.Error(err)
					}
				})
			}
			wg.Wait()
			if c, err := s.GetContact("EBob"); err != nil || c.Alias != "40" {
				t.Errorf("%+v (%v); want 40 changes", c, err)
			}
		})
	}
}

// A change that is refused changes nothing, and nobody is made a contact.
func TestAChangeThatIsRefusedOrOfNobodyWritesNothing(t *testing.T) {
	for name, s := range bothContactStores(t) {
		t.Run(name, func(t *testing.T) {
			if err := s.SaveContact(ContactRecord{AID: "EBob", Alias: "Bob", Status: "accepted"}); err != nil {
				t.Fatal(err)
			}
			no := errors.New("no")
			if err := s.ChangeContact("EBob", func(c *ContactRecord) error { c.Alias = "Bobby"; return no }); !errors.Is(err, no) {
				t.Errorf("answered %v", err)
			}
			if err := s.ChangeContact("ENobody", func(*ContactRecord) error { t.Error("asked for a change of nobody"); return nil }); !errors.Is(err, ErrNoSuchContact) {
				t.Errorf("nobody: answered %v", err)
			}
			if all, err := s.GetContacts(); err != nil || len(all) != 1 || all[0].Alias != "Bob" {
				t.Errorf("%+v (%v)", all, err)
			}
		})
	}
}
