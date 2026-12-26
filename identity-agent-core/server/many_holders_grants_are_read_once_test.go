package server

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// countingCredentials counts how often the whole credential store is read.
type countingCredentials struct {
	store.Store
	reads int
}

func (c *countingCredentials) GetCredentials() ([]store.CredentialRecord, error) {
	c.reads++
	return c.Store.GetCredentials()
}

// A list of many assets asks for the grants each holds in one read of the
// credential store, and gets for each what asking about that one gives: the
// same grants, in the same order, usable ones only when asked.
func TestManyHoldersGrantsAreReadOnceAndMatchOneAtATime(t *testing.T) {
	s, appAID, _ := provisionedApp(t)
	owner := s.OwnerRootAID()
	base := time.Now().UTC()
	holders := []string{appAID}
	for i := 0; i < 20; i++ {
		h := fmt.Sprintf("Eholder%02d", i)
		holders = append(holders, h)
		for k := 0; k < 3; k++ {
			rec := store.CredentialRecord{
				SAID: fmt.Sprintf("Egrant%02d-%d", i, k), SchemaSAID: schemas.AIAgentGrant.Schema.SAID,
				IssuerAID: owner, HolderAID: h, Status: "issued", RegistrySAID: "Eregistry",
				IssuedAt: base.Add(time.Duration(i*10+k) * time.Second).Format(time.RFC3339Nano),
			}
			if k == 0 {
				rec.Status = "revoked" // an older grant, replaced at a change
			}
			if err := s.DataStore.SaveCredential(rec); err != nil {
				t.Fatal(err)
			}
		}
		// Neither of these is a grant this identity issued to the holder.
		for _, other := range []store.CredentialRecord{
			{SAID: fmt.Sprintf("Eother%02d", i), SchemaSAID: schemas.AIAgentGrant.Schema.SAID, IssuerAID: "Esomebody", HolderAID: h, Status: "issued"},
			{SAID: fmt.Sprintf("Ectrl%02d", i), SchemaSAID: schemas.ControllerGrant.Schema.SAID, IssuerAID: owner, HolderAID: h, Status: "issued"},
		} {
			if err := s.DataStore.SaveCredential(other); err != nil {
				t.Fatal(err)
			}
		}
	}
	holders = append(holders, "Eholds-nothing", "")
	h := hostWrapper{s: s}

	for _, usableOnly := range []bool{false, true} {
		counted := &countingCredentials{Store: s.DataStore}
		replaceStore(t, s, counted)
		each, err := h.GrantsHeldByEach(holders, usableOnly)
		if err != nil {
			t.Fatal(err)
		}
		if counted.reads != 1 {
			t.Fatalf("usableOnly=%v: the credential store was read %d times for %d holders, want once", usableOnly, counted.reads, len(holders))
		}
		replaceStore(t, s, counted.Store)
		for _, holder := range holders {
			one := h.GrantsHeldBy(holder, usableOnly)
			if !reflect.DeepEqual(each[holder], one) {
				t.Fatalf("usableOnly=%v: %q holds %+v read with the others, %+v read alone", usableOnly, holder, each[holder], one)
			}
		}
		if n := len(each["Eholder05"]); (usableOnly && n != 2) || (!usableOnly && n != 3) {
			t.Fatalf("usableOnly=%v: Eholder05 holds %d grants", usableOnly, n)
		}
		if _, ok := each["Eholds-nothing"]; ok {
			t.Fatal("a holder with no grants is listed")
		}
	}
}

// unreadableCredentials is a credential store that cannot be read.
type unreadableCredentials struct{ store.Store }

func (unreadableCredentials) GetCredentials() ([]store.CredentialRecord, error) {
	return nil, errors.New("the credential store could not be read")
}

// When the credential store cannot be read, the grants of many assets are
// unknown, and the answer says so: an empty answer would read as each holding
// none, and a list of AI agents would show every one as in good standing.
func TestManyHoldersGrantsSayWhenTheStoreCannotBeRead(t *testing.T) {
	s, appAID, _ := provisionedApp(t)
	h := hostWrapper{s: s}
	if held, err := h.GrantsHeldByEach([]string{appAID}, false); err != nil || len(held[appAID]) == 0 {
		t.Fatalf("readable store: held %+v, err %v; want the app's grant and no error", held, err)
	}
	replaceStore(t, s, unreadableCredentials{Store: s.DataStore})
	held, err := h.GrantsHeldByEach([]string{appAID, "Eanother"}, false)
	if err == nil {
		t.Fatalf("an unreadable credential store answered %+v with no error", held)
	}
	if len(held) != 0 {
		t.Fatalf("an unreadable credential store still named grants: %+v", held)
	}
}
