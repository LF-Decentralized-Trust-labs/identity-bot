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
// at its attestation, with nothing sent to the machine: ended refused before
// the owner identity anchored, and held where it is, saying why, after.
func refusedWithNothingSent(t *testing.T, owner *CoreServer, id string, hits *int32, why string) {
	t.Helper()
	kept, err := owner.DataStore.FoundingAttempt(id)
	if err != nil {
		t.Fatal(err)
	}
	rec, a := resume(t, owner, id)
	want := store.AttemptRefused
	if anchoredAlready(kept.State) {
		want = kept.State
	}
	if a.State != want || a.Reason != reasonAttestationRefused || !strings.Contains(a.Error, why) {
		t.Fatalf("a kept attempt in %s was not refused at its attestation (%q) and left %s: %d %s",
			kept.State, why, want, rec.Code, rec.Body.String())
	}
	if n := atomic.LoadInt32(hits); n != 0 {
		t.Fatalf("the machine was sent %d requests for an attempt that is refused", n)
	}
}

// anchoredAlready is whether an attempt in state has had its founding
// anchored by its owner identity.
func anchoredAlready(state string) bool {
	return state == store.AttemptAnchored || state == store.AttemptCommitSent || state == store.AttemptCommitted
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

// aFoundingHeldAfterAnchoring is a founding a core of this build made to
// the point where its owner identity anchored it, held in state: anchored
// (the commit not yet sent), commit_sent (the machine took the commit and its
// answer was lost), or committed (the machine has not yet proved it holds the
// founded key). It answers the machine, its owner, the kept attempt and a
// count of the requests the machine has been sent.
func aFoundingHeldAfterAnchoring(t *testing.T, state string) (*foundingMachine, *CoreServer, store.FoundingAttempt, *int32) {
	t.Helper()
	vendor := aHardwareVendorStandIn(t)
	m, owner, code := aFoundingOffering(t, vendor.reportAt(t, anUnlistedMeasurement), vendor,
		launchedAt(anUnlistedMeasurement))
	inner := m.srv.Config.Handler
	var once, hits int32
	m.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		switch {
		case state == store.AttemptCommitSent && r.URL.Path == "/api/pairing/complete" && atomic.CompareAndSwapInt32(&once, 0, 1):
			inner.ServeHTTP(httptest.NewRecorder(), r) // taken, and its answer lost
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case state == store.AttemptAnchored && r.URL.Path == "/api/pairing/complete" && atomic.CompareAndSwapInt32(&once, 0, 1):
			w.WriteHeader(http.StatusServiceUnavailable) // not taken
			return
		case state == store.AttemptCommitted && r.URL.Path == "/api/identity/proof" && atomic.CompareAndSwapInt32(&once, 0, 1):
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		inner.ServeHTTP(w, r)
	})
	rec, a := adopt(t, owner, m.srv.URL, code, "")
	held := state
	if state == store.AttemptAnchored {
		held = store.AttemptCommitSent
	}
	if a.State != held {
		t.Fatalf("the founding was not held in %s: %s", held, rec.Body.String())
	}
	kept, err := owner.DataStore.FoundingAttempt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if state == store.AttemptAnchored {
		// As a device that stopped after anchoring, before it wrote that the
		// commit was sent.
		kept.State = store.AttemptAnchored
		if err := owner.DataStore.SaveFoundingAttempt(*kept); err != nil {
			t.Fatal(err)
		}
	}
	if x, _, _ := owner.DataStore.MachineOwnerIdentity(kept.OwnerAID); x.AnchoredM == "" || x.GivenUpFor != "" {
		t.Fatalf("the owner identity did not anchor the machine, or was given up: %+v", x)
	}
	atomic.StoreInt32(&hits, 0)
	return m, owner, *kept, &hits
}

// A founding held after its owner identity anchored it still completes when
// the owner's list of measurements has since stopped naming the machine's
// software (it expired or rotated): the list was applied before anchoring,
// and nothing is given up.
func TestAFoundingHeldAfterAnchoringCompletesWhenTheListChanges(t *testing.T) {
	for _, state := range []string{store.AttemptAnchored, store.AttemptCommitSent, store.AttemptCommitted} {
		t.Run(state, func(t *testing.T) {
			m, owner, kept, _ := aFoundingHeldAfterAnchoring(t, state)
			owner.AcceptedMeasurements = nil
			rec, a := resume(t, owner, kept.ID)
			if a.State != store.AttemptFounded {
				t.Fatalf("a founding held in %s did not complete after the list changed: %s", state, rec.Body.String())
			}
			founded(t, m, owner, a)
		})
	}
}

// A founding the other build anchored, resumed by a production core in
// each state after anchoring, is held where it is with the refusal said, and
// its owner identity is not given up; nothing is sent to the machine. The
// person can then abandon it through the abandon route, which asks the
// machine what became of the founding before anything is given up.
func TestAFoundingOfTheOtherBuildAfterAnchoringIsHeldForThePersonToAbandon(t *testing.T) {
	onlyInAProductionBuild(t)
	for _, state := range []string{store.AttemptAnchored, store.AttemptCommitSent, store.AttemptCommitted} {
		t.Run(state, func(t *testing.T) {
			_, owner, kept, hits := aFoundingHeldAfterAnchoring(t, state)
			// The kept offer's report as a development core accepts one: the
			// vendor's chain, with the debug marker, for the same keys.
			var offer pairingBeginResponse
			if err := json.Unmarshal([]byte(kept.Offer), &offer); err != nil {
				t.Fatal(err)
			}
			vendor := aHardwareVendorStandIn(t)
			offer.Attestation = base64.StdEncoding.EncodeToString(
				vendor.launchedAs(t, anUnlistedMeasurement, true)(bindingOf(t, offer)))
			raw, _ := json.Marshal(offer)
			kept.Offer = string(raw)
			if err := owner.DataStore.SaveFoundingAttempt(kept); err != nil {
				t.Fatal(err)
			}

			rec, a := resume(t, owner, kept.ID)
			if a.State != state || a.Reason != reasonAttestationRefused || !strings.Contains(a.Error, "read its memory") {
				t.Fatalf("a founding of the other build in %s was not held with its refusal: %s", state, rec.Body.String())
			}
			if n := atomic.LoadInt32(hits); n != 0 {
				t.Fatalf("the machine was sent %d requests for a founding that is held", n)
			}
			if x, _, _ := owner.DataStore.MachineOwnerIdentity(kept.OwnerAID); x.GivenUpFor != "" {
				t.Fatalf("the check gave the owner identity up for %s", x.GivenUpFor)
			}

			rec, a = abandon(t, owner, kept.ID)
			if a.State != store.AttemptAbandoned {
				t.Fatalf("the held founding could not be abandoned: %d %s", rec.Code, rec.Body.String())
			}
			if atomic.LoadInt32(hits) == 0 {
				t.Fatal("abandoning did not ask the machine what became of the founding")
			}
			x, _, _ := owner.DataStore.MachineOwnerIdentity(kept.OwnerAID)
			t.Logf("abandoned: %s (%s); the owner identity is given up for %q", a.Reason, a.Error, x.GivenUpFor)
		})
	}
}
