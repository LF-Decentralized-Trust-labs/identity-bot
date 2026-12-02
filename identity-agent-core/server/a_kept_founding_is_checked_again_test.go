package server

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"identity-agent-core/secureenclave"
	"identity-agent-core/store"
)

// A founding attempt kept on disk is checked again under the rules of the
// build that resumes it, before anything is sent to the machine or anchored.

// aCountingMachine is a stand-in for a machine that answers anything and
// counts every request it is sent.
func aCountingMachine(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// theStatesAfterTheOffer are the states an attempt is kept in between steps,
// after its offer was taken and before it ends.
var theStatesAfterTheOffer = []string{store.AttemptOffered, store.AttemptPrepareSent, store.AttemptChecked,
	store.AttemptAnchored, store.AttemptCommitSent, store.AttemptCommitted}

// keepAnAttempt keeps, in owner's store, an attempt in state whose kept offer
// carries the report attestation gives for the offer's binding, as a core of
// the other build would have kept it.
func keepAnAttempt(t *testing.T, owner *CoreServer, id, state, machineURL string, attestation func(string) []byte) {
	t.Helper()
	offer := aDevelopmentBoxOffer(t)
	offer.ExchangeID = "kept-exchange"
	offer.Attestation = base64.StdEncoding.EncodeToString(attestation(bindingOf(t, *offer)))
	raw, _ := json.Marshal(offer)
	params, _ := json.Marshal(map[string]string{"adoption_code": "a-code"})
	a := store.FoundingAttempt{ID: id, MachineURL: machineURL, State: state, Offer: string(raw), Params: string(params),
		ExchangeID: offer.ExchangeID, ClaimerAID: "Eclaimer", OwnerAID: "Eclaimer"}
	if state != store.AttemptOffered {
		a.PrepareRequest = []byte(`{}`)
	}
	if state != store.AttemptOffered && state != store.AttemptPrepareSent {
		a.MachineAID = "Emachine"
	}
	if err := owner.DataStore.SaveFoundingAttempt(a); err != nil {
		t.Fatal(err)
	}
}

// refusedWithNothingSent resumes the kept attempt id and requires it refused
// at its attestation, with nothing sent to the machine.
func refusedWithNothingSent(t *testing.T, owner *CoreServer, id string, hits *int32, why string) {
	t.Helper()
	rec, a := resume(t, owner, id)
	if a.State != store.AttemptRefused || a.Reason != reasonAttestationRefused || !strings.Contains(a.Error, why) {
		t.Fatalf("a kept attempt was not refused at its attestation (%q): %d %s", why, rec.Code, rec.Body.String())
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("the machine was sent %d requests for an attempt that is refused", n)
	}
}

// The reviewer's probe, kept: a production core resuming an attempt a
// development core kept in state offered, whose kept offer carries a
// development-root report, refuses it before asking the machine anything.
func TestAProductionCoreRefusesAnOfferedAttemptADevelopmentCoreKept(t *testing.T) {
	onlyInAProductionBuild(t)
	owner := adoptingOwner(t)
	machine, hits := aCountingMachine(t)
	keepAnAttempt(t, owner, "kept-by-development", store.AttemptOffered, machine.URL,
		theDevelopmentReportAt(t, secureenclave.DevMeasurement()))
	refusedWithNothingSent(t, owner, "kept-by-development", hits, "read its memory")
}

// A development core resuming an attempt a production core kept, in every
// state after the offer, on a machine launched without the debug marker,
// refuses it as launched for production before sending anything.
func TestADevelopmentCoreRefusesAnAttemptAProductionCoreKept(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	for _, state := range theStatesAfterTheOffer {
		t.Run(state, func(t *testing.T) {
			owner := adoptingOwner(t)
			owner.AcceptedMeasurements = [][]byte{launchedAt(anUnlistedMeasurement)}
			vendor.checks(owner)
			machine, hits := aCountingMachine(t)
			keepAnAttempt(t, owner, "kept-by-production", state, machine.URL,
				vendor.launchedAs(t, anUnlistedMeasurement, false))
			refusedWithNothingSent(t, owner, "kept-by-production", hits, "launched as production")
		})
	}
}

// A kept attempt whose report passes resumes normally in the same build, and
// the hardware vendor's service is asked only for the first check: the check
// again before anchoring finds its certificates already held.
func TestAKeptAttemptThatStillPassesResumesAndAsksTheVendorOnce(t *testing.T) {
	vendor := aHardwareVendorStandIn(t)
	var asked int32
	inner := vendor.srv.Config.Handler
	vendor.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&asked, 1)
		inner.ServeHTTP(w, r)
	})
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(anUnlistedMeasurement))
	theMachineIsNotReadyOnce(m, "/api/provisioning/expect")

	rec, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptOffered || a.Reason != reasonWaitingForMachine {
		t.Fatalf("the founding did not wait at its offer: %s", rec.Body.String())
	}
	rec, a = resume(t, owner, a.ID)
	if a.State != store.AttemptFounded {
		t.Fatalf("a kept attempt whose report passes did not resume to founded: %s", rec.Body.String())
	}
	if n := atomic.LoadInt32(&asked); n != 2 {
		t.Fatalf("the vendor's service was asked %d times in one founding, want 2 (its certificate and its chain, once)", n)
	}
}

// The vendor's service not answering when the report is checked again before
// anchoring is a wait, never an acceptance: nothing is anchored until it
// answers, and then the founding completes.
func TestAnUnreachableVendorBeforeAnchoringIsAWait(t *testing.T) {
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(anUnlistedMeasurement))
	theMachineIsNotReadyOnce(m, "/api/provisioning/expect")
	_, a := adopt(t, owner, m.srv.URL, code, "")
	if a.State != store.AttemptOffered {
		t.Fatalf("the founding did not wait at its offer: %+v", a)
	}

	// As after a restart: the certificates are no longer held, and the
	// vendor's service does not answer.
	up := owner.snpVerifier
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	owner.snpVerifier = secureenclave.NewAMDKDSVerifier("")
	owner.snpVerifier.BaseURL = down.URL
	owner.snpVerifier.HTTPClient = down.Client()

	rec, a := resume(t, owner, a.ID)
	if a.State != store.AttemptChecked || a.Reason != reasonWaitingForAttestation {
		t.Fatalf("an unreachable vendor before anchoring did not give a wait: %s", rec.Body.String())
	}
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(a.OwnerAID); x.AnchoredM != "" {
		t.Fatalf("the owner identity anchored %s while the vendor did not answer", x.AnchoredM)
	}

	owner.snpVerifier = up
	rec, a = resume(t, owner, a.ID)
	if a.State != store.AttemptFounded {
		t.Fatalf("the founding did not complete once the vendor answered: %s", rec.Body.String())
	}
}

// theMachineIsNotReadyOnce makes m answer 503 to the first request to path.
func theMachineIsNotReadyOnce(m *foundingMachine, path string) {
	inner := m.srv.Config.Handler
	var once int32
	m.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path && atomic.CompareAndSwapInt32(&once, 0, 1) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		inner.ServeHTTP(w, r)
	})
}

// A development core resuming a kept attempt says the measurement went
// unchecked because its own check again says so, not because the kept offer
// does: a kept offer that does not say it is answered with it all the same.
func TestAResumedAttemptSaysAMeasurementWentUncheckedFromTheCheckAgain(t *testing.T) {
	onlyInADevelopmentBuild(t)
	vendor := aHardwareVendorStandIn(t)
	owner := adoptingOwner(t)
	owner.AcceptedMeasurements = [][]byte{secureenclave.DevMeasurement()}
	vendor.checks(owner)
	machine, _ := aCountingMachine(t)
	keepAnAttempt(t, owner, "kept-without-saying", store.AttemptOffered, machine.URL,
		vendor.reportAt(t, anUnlistedMeasurement))
	rec, a := resume(t, owner, "kept-without-saying")
	if a.UncheckedMeasurement != hex.EncodeToString(launchedAt(anUnlistedMeasurement)) {
		t.Fatalf("a resumed attempt does not say its measurement went unchecked: %s", rec.Body.String())
	}
}
