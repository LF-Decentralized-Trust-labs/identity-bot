package server

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"identity-agent-core/drivers"
	"identity-agent-core/store"

	keri "github.com/grapeid/keri-go"
)

// A revocation made and kept here whose anchor is not in the key log: the device
// is asked to anchor that one, never a second, and both logs then withdraw the
// grant. Asked by the owner now, or by itself for a removal of before.
func TestARevocationKeptAndNotAnchoredIsAskedForAsItIs(t *testing.T) {
	for _, when := range []string{"removed now", "removed before", "recorded as revoked"} {
		t.Run(when, func(t *testing.T) {
			c := newTwoCores(t)
			gs, saids := c.machines(t, 1)
			s := c.restarted(t)
			rec, _ := s.DataStore.GetCredential(saids[0])
			p, err := s.KeriDriver.(drivers.PreparedRevoker).PrepareRevocation(rec.IssuerAID, rec.SAID, rec.RegistrySAID, rec.IssSAID)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.keepCredentialEvent(rec.RegistrySAID, rec.SAID, base64.StdEncoding.EncodeToString(p.RevRaw)); err != nil {
				t.Fatal(err)
			}
			if when == "removed now" {
				if err := s.revokeController(gs[0].ControllerAID); err != nil {
					t.Fatal(err)
				}
			} else {
				c.missed(t, gs[0], saids[0])
				if when == "recorded as revoked" {
					if err := s.DataStore.UpdateCredentialStatus(saids[0], "revoked"); err != nil {
						t.Fatal(err)
					}
				}
				s.tick()
			}
			c.isAsked(t, "withdraw one")
			if r, err := s.removalOf(gs[0].ControllerAID); err != nil || r.State != removalWaitsForTheDevice || r.Withdrawal != "waiting" {
				t.Fatalf("the owner is told %+v, %v", r, err)
			}
			payload, _ := base64.StdEncoding.DecodeString(waiting(t, s)[0].PayloadB64)
			var asked struct {
				A []struct{ D string } `json:"a"`
			}
			if json.Unmarshal(payload, &asked) != nil || len(asked.A) != 1 || asked.A[0].D != p.RevSAID {
				t.Fatalf("the device is asked to anchor %s, not the revocation kept here", payload)
			}
			c.signsOne(t)
			s.tick()
			c.isAsked(t, "nothing")
			c.logsAgree(t)
			if left := c.standing(t, saids...); len(left) != 0 {
				t.Fatal("the published key log does not withdraw it")
			}
			if _, status, err := s.credentialLog(rec.RegistrySAID, rec.SAID); err != nil || status != keri.StatusRevoked {
				t.Fatalf("whoever reads the credential's log finds %q, %v", status, err)
			}
			if rows := askingRows(t, s, saids[0]); len(rows) != 1 || rows[0].ResultStatus != "ok" {
				t.Fatalf("the Activity list says %+v", rows)
			}
		})
	}
}

// One kept here that does not fit the grant in the key log can't be asked for, and
// the owner reads that once, never that it is asked later.
func TestAKeptRevocationThatDoesNotFitIsSaid(t *testing.T) {
	c := newTwoCores(t)
	gs, saids := c.machines(t, 1)
	s := c.requester.s
	rec, _ := s.DataStore.GetCredential(saids[0])
	raw, err := keri.BuildRevocation(keri.RevocationInput{CredentialSAID: rec.SAID, Registry: rec.RegistrySAID,
		PriorISSSAID: rec.IxnSAID, DT: time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := keri.VerifyTELEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DataStore.AppendCredentialTELEvent(store.CredentialTELEvent{RegistrySAID: rec.RegistrySAID, AcdcSAID: rec.SAID,
		Seq: 1, Kind: "rev", SAID: ev.SAID, RawB64: base64.StdEncoding.EncodeToString(raw)}); err != nil {
		t.Fatal(err)
	}
	c.missed(t, gs[0], saids[0])
	for range 3 {
		s.tick()
	}
	c.isAsked(t, "nothing")
	withdrawingListed(t, s, gs[0].ControllerAID, "not_asked")
	rows := askingRows(t, s, saids[0])
	if len(rows) != 1 || rows[0].ResultStatus != "error" || !strings.Contains(rows[0].Reason, "does not fit the grant in the key log") || strings.Contains(rows[0].Reason, "later") {
		t.Fatalf("the Activity list says %+v", rows)
	}
}
