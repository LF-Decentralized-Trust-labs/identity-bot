package server

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"identity-agent-core/schemas"
	"identity-agent-core/store"
)

// A credential issued outside a registry is accepted at a sign-in that asks for it until its issuer revokes it, and is
// refused there and by every verification from then on.
func TestARevokedCredentialThatNamesNoRegistryIsRefused(t *testing.T) {
	s := newControllerWorld(t).s
	const holder = "Eemployee"
	schema, issuer := schemas.EmployeeAuthorization.SAID, s.OwnerRootAID()
	body, _ := json.Marshal(map[string]any{"schema_said": schema, "holder_aid": holder,
		"claims": map[string]any{"org_name": "Acme", "org_aid": issuer, "employee_name": "Ann", "role": "Clerk"}})
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(http.MethodPost, "/api/credential/issue", string(body)))
	var issued struct {
		Said string `json:"acdc_said"`
		Acdc string `json:"acdc_json_b64"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("issuing it: %d %s", rec.Code, rec.Body)
	}
	cred, err := readCredentialHere(issued.Acdc)
	if err != nil {
		t.Fatal(err)
	}
	if cred.Registry != "" {
		t.Fatal("it names a registry, so this test shows nothing")
	}
	accepted := func() (bool, string) {
		ok, _, why := s.credentialGate(t.Context(), []any{map[string]any{"schema_said": schema, "issuer_aid": issuer,
			"status": "issued", "acdc_json_b64": issued.Acdc}}, holder, schema, issuer)
		return ok, why
	}

	if ok, why := accepted(); !ok {
		t.Fatalf("it was refused before it was revoked: %s", why)
	}
	if got := s.localRevocationState(cred); got.status != revocationNoRegistryState {
		t.Errorf("before it was revoked its state reads %+v", got)
	}

	rec = httptest.NewRecorder()
	s.router.ServeHTTP(rec, local(http.MethodPost, "/api/credentials/"+issued.Said+"/revoke", ""))
	if rec.Code != http.StatusOK {
		t.Fatalf("revoking it: %d %s", rec.Code, rec.Body)
	}
	if ok, _ := accepted(); ok {
		t.Error("a sign-in that asks for it accepts it after it was revoked")
	}
	if v := verifyHere(t, s, issued.Acdc); v.Verified || v.Checks["not_revoked"] != false {
		t.Errorf("verifying it after it was revoked reads %+v", v)
	}

	// Its holder, who is not its issuer, sends it: it is not taken in, and what is held stays as it is.
	if err := s.DataStore.SaveContact(store.ContactRecord{AID: holder, Status: "accepted"}); err != nil {
		t.Fatal(err)
	}
	acdc, err := base64.StdEncoding.DecodeString(issued.Acdc)
	if err != nil {
		t.Fatal(err)
	}
	sent, _ := json.Marshal(credentialDelivery{SAID: issued.Said, SchemaSAID: schema, AcdcJSON: string(acdc)})
	if err := (credentialIssuance{}).Perform(s, InboundMessage{FromAID: holder, Body: sent}); err == nil {
		t.Error("its holder sent it, and it was taken in")
	}
	if held, _ := s.DataStore.GetCredential(issued.Said); held == nil || held.Status != "revoked" {
		t.Errorf("after its holder sent it, it is held as %+v", held)
	}
	if ok, _ := accepted(); ok {
		t.Error("a sign-in accepts it again after its holder sent it")
	}

	// A record somebody else is named the issuer of says nothing about it.
	foreign := *cred
	foreign.Issuer = "Esomebodyelse"
	if got := s.localRevocationState(&foreign); got.status != revocationNoRegistryState {
		t.Errorf("another issuer's credential reads %+v", got)
	}
}
