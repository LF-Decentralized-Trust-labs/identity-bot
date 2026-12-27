package keriengine

import (
	"strings"
	"testing"

	"identity-agent-core/drivers"

	keri "github.com/grapeid/keri-go"
)

// finds fails unless name finds the identity aid in e.
func finds(t *testing.T, e *Engine, name, aid string) {
	t.Helper()
	kel, err := e.GetKel(name)
	if err != nil || kel.AID != aid {
		t.Errorf("%q finds %+v (%v), want %s", name, kel, err, aid)
	}
}

// Every way an identity is given a name a person may have written: none takes
// the place of an identity held under its own identifier, or under a name the
// core chose, and each new identity is found by its own identifier.
func TestANameGivenTakesNoOtherIdentitysPlace(t *testing.T) {
	type founds func(t *testing.T, e *Engine, name string) (aid string, err error)
	approvedLater := func(t *testing.T, e *Engine, name string) (string, error) {
		p, err := e.PrepareDelegatedInception("approver", newKey(t), newKey(t), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = e.AppendPreparedDelegation("approver", name, p, nil)
		return p.AID, err
	}
	ways := map[string]founds{
		"named": func(t *testing.T, e *Engine, name string) (string, error) {
			r, err := e.CreateInceptionNamed(newKey(t), newKey(t), name)
			if err != nil {
				return "", err
			}
			return r.AID, nil
		},
		"owned": func(t *testing.T, e *Engine, name string) (string, error) {
			r, err := e.CreateOwnedInception(newKey(t), newKey(t), name, "EIhLpLUn_hMTqKsHknErVzsYjiqLbrSmlycyydw4dsQ4")
			if err != nil {
				return "", err
			}
			return r.AID, nil
		},
		"an approval signed elsewhere": approvedLater,
		"reinstated": func(t *testing.T, e *Engine, name string) (string, error) {
			pub, next := newKey(t), newKey(t)
			r, err := e.CreateDelegatedInception(pub, next, "", "approver")
			if err != nil {
				t.Fatal(err)
			}
			e.Forget(r.AID)
			_, err = e.ReinstateDelegatedIdentity(pub, next, name, "approver")
			return r.AID, err
		},
	}
	if keri.PostQuantumTestCodes() {
		ways["hybrid"] = func(t *testing.T, e *Engine, name string) (string, error) {
			r, err := e.CreateHybridInception(name)
			if err != nil {
				return "", err
			}
			return r.AID, nil
		}
	}
	for way, found := range ways {
		t.Run(way, func(t *testing.T) {
			e := NewWithSecretStore(keri.NewMemoryKeyStore())
			own, err := e.Incept(drivers.InceptionRequest{PublicKey: newKey(t), NextPublicKey: newKey(t)})
			if err != nil {
				t.Fatal(err)
			}
			approver, err := e.Incept(drivers.InceptionRequest{PublicKey: newKey(t), NextPublicKey: newKey(t), Name: "approver"})
			if err != nil {
				t.Fatal(err)
			}
			for _, taken := range []struct{ name, aid string }{{own.AID, own.AID}, {"approver", approver.AID}} {
				made, err := found(t, e, taken.name)
				if err != nil {
					t.Fatalf("an identity called %q is not held: %v", taken.name, err)
				}
				finds(t, e, taken.name, taken.aid)
				finds(t, e, made, made)
				if name, held, err := e.NameHolding(made); err != nil || !held || name != made {
					t.Errorf("the identity called %q is said to be found by %q (%v, %v)", taken.name, name, held, err)
				}
			}
			// The one whose name was used goes on writing its log.
			if _, err := e.Interact(own.AID, []interface{}{map[string]string{"d": "x"}}); err != nil {
				t.Errorf("the identity cannot extend its log: %v", err)
			}
			// Compared as the engine compares names: exactly. Another spelling
			// is another name, and finds what was given it.
			for _, other := range []string{strings.ToLower(own.AID), own.AID + " ", "Approver"} {
				made, err := found(t, e, other)
				if err != nil {
					t.Fatal(err)
				}
				finds(t, e, other, made)
				finds(t, e, own.AID, own.AID)
			}
		})
	}
}

// A name the core holds an identity under finds that one also where somebody
// gave it to another first, as a contact's log does that is loaded after.
func TestANameTheCoreChoseFindsItsOwnWhicheverCameFirst(t *testing.T) {
	e := New()
	site, err := e.CreateInceptionNamed(newKey(t), newKey(t), "rel-a-contact")
	if err != nil {
		t.Fatal(err)
	}
	ours, err := e.Incept(drivers.InceptionRequest{PublicKey: newKey(t), NextPublicKey: newKey(t), Name: "rel-a-contact"})
	if err != nil {
		t.Fatal(err)
	}
	finds(t, e, "rel-a-contact", ours.AID)
	finds(t, e, site.AID, site.AID)
}

// An identifier finds the identity it identifies or nothing: while that one is
// not held, an identity called by it does not answer for it.
func TestAnIdentifierNeverFindsAnotherIdentity(t *testing.T) {
	e := New()
	own, err := e.Incept(drivers.InceptionRequest{PublicKey: newKey(t), NextPublicKey: newKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateInceptionNamed(newKey(t), newKey(t), own.AID); err != nil {
		t.Fatal(err)
	}
	e.Forget(own.AID)
	if kel, err := e.GetKel(own.AID); err == nil {
		t.Fatalf("an identifier no longer held finds %s", kel.AID)
	}
}

// Of two identities given one name, the first keeps it; one this engine's
// identity approved keeps it before one nobody approved, whichever is held first.
func TestANameGivenTwiceStaysWithTheOneApproved(t *testing.T) {
	e := New()
	if _, err := e.CreateInceptionNamed(newKey(t), newKey(t), "root"); err != nil {
		t.Fatal(err)
	}
	first, err := e.CreateInceptionNamed(newKey(t), newKey(t), "Shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateInceptionNamed(newKey(t), newKey(t), "Shop"); err != nil {
		t.Fatal(err)
	}
	finds(t, e, "Shop", first.AID)

	p, err := e.PrepareDelegatedInception("root", newKey(t), newKey(t), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.AppendPreparedDelegation("root", "Shop", p, nil); err != nil {
		t.Fatalf("an approval already signed is refused for a name: %v", err)
	}
	finds(t, e, "Shop", p.AID)
	if _, err := e.CreateInceptionNamed(newKey(t), newKey(t), "Shop"); err != nil {
		t.Fatal(err)
	}
	finds(t, e, "Shop", p.AID)
}
