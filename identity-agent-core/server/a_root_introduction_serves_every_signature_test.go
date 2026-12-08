package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/go-chi/chi/v5"

	"identity-agent-core/drivers"
	"identity-agent-core/keriengine"
)

// An organisation's rotation is signed by its machine and its owners. The
// list served beside its root introduction, one entry per event, holds every
// one of those signatures, so a reader that has only that list (and not each
// record's own) still verifies the log. Served as the first signature alone,
// the rotation's owners' signatures were missing and the log did not verify.
func TestTheRootIntroductionServesEverySignatureOfAnEvent(t *testing.T) {
	o := aFoundedOrganisation(t)
	o.aPerson(deviceC, 20)
	o.bringIn(t, deviceC, 1)

	events, err := o.m.DataStore.GetEvents(o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	last := events[len(events)-1].ControllerSignatures()
	if len(last) < 2 {
		t.Fatalf("the owners' rotation holds %d signatures; the test needs several", len(last))
	}

	// Serve the introduction with every record's own list taken away, so only
	// the list beside the log can carry the signatures.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		router := chi.NewRouter()
		router.Get("/public/oobi/{aid}", o.m.handleOobiServe)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, r)
		var doc map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
			t.Errorf("the introduction is not JSON: %v", err)
			return
		}
		if kel, ok := doc["kel"].([]any); ok {
			for _, e := range kel {
				if m, ok := e.(map[string]any); ok {
					delete(m, "signatures")
					delete(m, "cesr_signatures")
				}
			}
		}
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer srv.Close()

	res, err := http.Get(srv.URL + "/public/oobi/" + o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		CesrSignatures []string `json:"cesr_signatures"`
	}
	_ = json.NewDecoder(res.Body).Decode(&doc)
	res.Body.Close()
	if len(doc.CesrSignatures) != len(events) {
		t.Fatalf("%d entries for %d events", len(doc.CesrSignatures), len(events))
	}
	if got := drivers.SignaturesOfAnEntry(doc.CesrSignatures[len(events)-1]); !slices.Equal(got, last) {
		t.Errorf("the rotation's entry holds %v, want every signature %v", got, last)
	}
	if got := doc.CesrSignatures[0]; got != events[0].ControllerSignatures()[0] {
		t.Errorf("an event one key signed is served as %q, not its signature", got)
	}

	out, err := keriengine.ResolveOobiWith(nil, srv.URL+"/public/oobi/"+o.a.MachineAID)
	if err != nil {
		t.Fatal(err)
	}
	if !out.KelVerified {
		t.Errorf("the organisation's log, read from the list beside it, does not verify: %v", out.ValidationErrors)
	}
}
