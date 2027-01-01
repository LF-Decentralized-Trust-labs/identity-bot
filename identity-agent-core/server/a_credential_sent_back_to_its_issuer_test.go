package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// beforeItReceives does something in the moment before a credential that came
// from outside is kept, after everything that was read for it.
type beforeItReceives struct {
	store.Store
	do func()
}

func (b *beforeItReceives) ReceiveCredential(rec store.CredentialRecord) (bool, error) {
	if do := b.do; do != nil {
		b.do = nil
		do()
	}
	return b.Store.ReceiveCredential(rec)
}

// A credential sent or handed back to the Identity Agent that issued it does not
// undo its withdrawal: not where it is withdrawn in the moment it comes back, and
// not where its record was gone.
func TestACredentialSentBackToItsIssuerStaysWithdrawn(t *testing.T) {
	const holder = "Eemployee"
	schema := schemas.EmployeeAuthorization.SAID
	for _, byHand := range []bool{false, true} {
		for _, gone := range []bool{false, true} {
			s := newControllerWorld(t).s
			issuer := s.OwnerRootAID()
			if err := s.DataStore.SaveContact(store.ContactRecord{AID: holder, Status: "accepted"}); err != nil {
				t.Fatal(err)
			}
			rec := asksTheCore(s, http.MethodPost, "/api/credential/issue", map[string]any{"schema_said": schema, "holder_aid": holder,
				"claims": map[string]any{"org_name": "Acme", "org_aid": issuer, "employee_name": "Ann", "role": "Clerk"}})
			var issued struct {
				Said string `json:"acdc_said"`
				Acdc string `json:"acdc_json_b64"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || rec.Code != http.StatusCreated {
				t.Fatalf("issuing it: %d %s", rec.Code, rec.Body)
			}
			accepted := func() bool {
				ok, _, _ := s.credentialGate(t.Context(), []any{map[string]any{"schema_said": schema, "issuer_aid": issuer,
					"status": "issued", "acdc_json_b64": issued.Acdc}}, holder, schema, issuer)
				return ok
			}
			if !accepted() {
				t.Fatal("it is not accepted before it is withdrawn, so this test shows nothing")
			}
			revoke := func() int {
				return asksTheCore(s, http.MethodPost, "/api/credentials/"+issued.Said+"/revoke", nil).Code
			}
			was := held(t, s, issued.Said)
			if _, err := recordDB(t, s).Exec(`DELETE FROM credentials WHERE said = ?`, issued.Said); err != nil {
				t.Fatal(err)
			}
			if !gone {
				// Recorded and revoked between what is read for it and its keeping.
				replaceStore(t, s, &beforeItReceives{Store: s.DataStore, do: func() {
					if err := s.DataStore.SaveCredential(was); err != nil {
						t.Fatal(err)
					}
					if code := revoke(); code != http.StatusOK {
						t.Fatalf("revoking it: %d", code)
					}
				}})
			}
			acdc, err := base64.StdEncoding.DecodeString(issued.Acdc)
			if err != nil {
				t.Fatal(err)
			}
			if byHand {
				got := asksTheCore(s, http.MethodPost, "/api/credentials/receive", map[string]any{"acdc_json": string(acdc)})
				if got.Code != http.StatusCreated {
					t.Errorf("gone %v: handed back: %d %s", gone, got.Code, got.Body)
				}
			} else {
				body, _ := json.Marshal(credentialDelivery{SAID: issued.Said, SchemaSAID: schema, AcdcJSON: string(acdc)})
				// Its holder is not its issuer, so it is not taken in, even at an
				// identity it is made out to.
				if err := (credentialIssuance{}).Perform(s, InboundMessage{ToAID: holder, FromAID: holder, Body: body}); err == nil {
					t.Errorf("gone %v: sent by its holder it was taken in", gone)
				}
			}
			now, err := s.DataStore.GetCredential(issued.Said)
			if err != nil {
				t.Fatal(err)
			}
			if kept := byHand || !gone; (now != nil) != kept || kept && now.IssuerAID != issuer {
				t.Errorf("by hand %v, gone %v: it is kept as %+v", byHand, gone, now)
				continue
			}
			if gone && now != nil {
				if code := revoke(); code != http.StatusOK {
					t.Errorf("by hand %v: revoking what was kept: %d", byHand, code)
				}
			}
			if !gone && (now == nil || now.Status != "revoked") {
				t.Errorf("by hand %v: withdrawn as it came back, it is %+v", byHand, now)
			}
			if (now != nil || !gone) && accepted() {
				t.Errorf("by hand %v, gone %v: a sign-in accepts it after it was withdrawn", byHand, gone)
			}
		}
	}
}
