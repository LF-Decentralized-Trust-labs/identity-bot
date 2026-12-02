package keriengine

import (
	"encoding/json"
	"strings"
	"testing"

	keri "github.com/grapeid/keri-go"
)

// machineKey is a key this engine's test signer signs with, as a machine
// signs with the keys its seed derives.
func machineKey(t *testing.T) *keri.SoftwareSigner {
	t.Helper()
	s, err := testSigner(true)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// What the recovery rotation a restore by approval makes does to an identity
// whose key state holds its owners' keys. The identity is founded with the
// machine's key; an ownership ceremony's first rotation, as it is written
// (owner_ceremony_rotation.go: the machine's key first and each owner's after,
// every key signing, the next threshold over each party's digests), adds one
// owner. A restore then rotates with the machine's next key alone, through
// RotateToMultisig, as rotateCarryingTheCommitment does.
//
// The engine refuses it where the ceremony's next threshold needs the
// owner's next key too, and adds it, dropping the owner from the key state,
// where the next threshold is met by the machine's digest alone. Neither is
// what a restore of an owned identity should do, which is why a restore by
// approval refuses an identity whose key state at the approved tip holds
// more than one key (ADR-029 Amendment 8, limit 18).
func TestARecoveryRotationAfterOwnersJoined(t *testing.T) {
	cases := []struct {
		name    string
		nt      json.RawMessage
		twoEach bool
		added   bool
	}{
		{name: "one digest each, next threshold 1", nt: json.RawMessage(`"1"`), added: true},
		{name: "two digests each, every party must act", nt: json.RawMessage(`[["1","1"],["1","1"]]`), twoEach: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := New()
			e.SetEventSignature(testEventSignature)
			m := []*keri.SoftwareSigner{machineKey(t), machineKey(t), machineKey(t), machineKey(t), machineKey(t)}
			owner, ownerNext, ownerAlso := appKey(t), appKey(t), appKey(t)
			p, err := e.Prepare(PrepareRequest{Ilk: "icp", Keys: []string{pubOf(t, m[0])}, Kt: one,
				Next: []string{digestOf(t, m[1])}, Nt: one})
			if err != nil {
				t.Fatal(err)
			}
			res, err := e.Commit("", p.Raw, []string{signAt(t, m[0], p.Raw, 0, 0)}, nil)
			if err != nil {
				t.Fatal(err)
			}
			aid := res.AID

			next := []string{digestOf(t, m[2]), digestOf(t, ownerNext)}
			if c.twoEach {
				next = []string{digestOf(t, m[2]), digestOf(t, m[3]), digestOf(t, ownerNext), digestOf(t, ownerAlso)}
			}
			p, err = e.Prepare(PrepareRequest{Name: aid, Ilk: "rot", Keys: []string{pubOf(t, m[1]), pubOf(t, owner)},
				Kt: json.RawMessage(`"2"`), Next: next, Nt: c.nt, After: &Place{SN: 0, SAID: aid}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Commit(aid, p.Raw, []string{signAt(t, m[1], p.Raw, 0, 0), signAt(t, owner, p.Raw, 1, -1)}, nil); err != nil {
				t.Fatalf("the ceremony's rotation: %v", err)
			}

			resp, err := e.RotateToMultisig(aid, []string{pubOf(t, m[2])}, []string{digestOf(t, m[4])}, "1", "1", nil)
			kel, _ := e.GetKel(aid)
			t.Logf("RotateToMultisig answered err=%v; the log holds %d events", err, kel.EventCount)
			if c.added {
				if err != nil || kel.EventCount != 3 || len(resp.Keys) != 1 {
					t.Fatalf("the machine's one-key rotation was not added (%v)", err)
				}
				return // the owner's key is no longer in the key state
			}
			if err == nil || kel.EventCount != 2 || !strings.Contains(err.Error(), "not authorised") {
				t.Fatalf("a one-key rotation the owner's commitment also needs answered %v, the log %d events", err, kel.EventCount)
			}
		})
	}
}
